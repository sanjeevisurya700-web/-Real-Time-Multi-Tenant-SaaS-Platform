import { Router } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import multer from 'multer';
import { z } from 'zod';
import { config } from '../config.js';
import { DocumentFile, Project, Role, User } from '../models/index.js';
import { assertTenant } from '../middleware/tenantGuard.js';
import { limiter } from '../middleware/security.js';
import { requirePerm } from '../middleware/rbac.js';
import { audit } from '../services/audit.js';
import { notifyUsers } from '../services/notify.js';
import { emitToOrg } from '../services/realtime.js';
import { isSuper } from '../permissions.js';
import { h } from '../utils/async.js';
import { HttpError, badRequest, forbidden, notFound } from '../utils/errors.js';
import { pageMeta, parseListQuery } from '../utils/query.js';
import { objectId, optText, validId } from '../utils/validate.js';

/* ---------- storage: random names, per-tenant folder, AES-256-GCM at rest with a per-tenant key ---------- */
const root = path.resolve(config.uploadDir);
const tenantKey = (orgId) =>
  Buffer.from(crypto.hkdfSync('sha256', config.fileEncryptionKey, String(orgId), 'tenantly-file-v1', 32));
const encrypt = (orgId, buf) => {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', tenantKey(orgId), iv);
  const enc = Buffer.concat([c.update(buf), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), enc]);
};
const decrypt = (orgId, buf) => {
  const d = crypto.createDecipheriv('aes-256-gcm', tenantKey(orgId), buf.subarray(0, 12));
  d.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([d.update(buf.subarray(28)), d.final()]);
};
const filePath = (orgId, storedName) => {
  if (!/^[a-f\d]{32}$/.test(storedName) || !/^[a-f\d]{24}$/i.test(String(orgId))) throw new Error('bad path component');
  return path.join(root, String(orgId), storedName);
};

/* ---------- upload validation: extension allow-list + magic bytes ---------- */
const TYPES = {
  '.pdf': { mime: 'application/pdf', magic: [0x25, 0x50, 0x44, 0x46] },
  '.png': { mime: 'image/png', magic: [0x89, 0x50, 0x4e, 0x47] },
  '.jpg': { mime: 'image/jpeg', magic: [0xff, 0xd8, 0xff] },
  '.jpeg': { mime: 'image/jpeg', magic: [0xff, 0xd8, 0xff] },
  '.docx': { mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', magic: [0x50, 0x4b, 0x03, 0x04] },
  '.xlsx': { mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', magic: [0x50, 0x4b, 0x03, 0x04] },
  '.txt': { mime: 'text/plain', text: true },
  '.csv': { mime: 'text/csv', text: true },
};
const sniffOk = (ext, buf) => {
  const t = TYPES[ext];
  if (t.magic) return t.magic.every((b, i) => buf[i] === b);
  return !buf.subarray(0, 2048).includes(0); // text files must not contain NUL bytes
};

const upload = multer({
  storage: multer.memoryStorage(), // buffered (<= maxUploadBytes) so we can validate + encrypt before anything touches disk
  limits: { fileSize: config.maxUploadBytes, files: 1, fields: 10, parts: 12 },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (!TYPES[ext]) return cb(new HttpError(415, 'UNSUPPORTED_TYPE', `File type "${ext || 'unknown'}" is not allowed`));
    cb(null, true);
  },
});

const metaSchema = z.object({
  title: z.string().trim().min(1).max(200).transform((s) => s.replace(/[<>]/g, '')).optional(),
  visibility: z.enum(['org', 'restricted', 'private']).default('org'),
  allowedRoles: z.preprocess((v) => (typeof v === 'string' ? (v ? v.split(',') : []) : v), z.array(objectId).max(20)).default([]),
  project: objectId.optional(),
}).strict();
const patchSchema = z.object({ title: optText(200).optional(), visibility: z.enum(['org', 'restricted', 'private']).optional(), allowedRoles: z.array(objectId).max(20).optional() }).strict();

/** Document-level ACL on top of tenant isolation + RBAC. */
export const canAccess = (auth, doc) =>
  isSuper(auth.permissions) || String(doc.uploadedBy) === auth.userId || doc.visibility === 'org' ||
  (doc.visibility === 'restricted' && doc.allowedRoles.map(String).includes(auth.roleId));
const aclFilter = (auth) =>
  isSuper(auth.permissions) ? {} : { $or: [{ visibility: 'org' }, { uploadedBy: auth.userId }, { visibility: 'restricted', allowedRoles: auth.roleId }] };

const safeName = (n) => n.replace(/[^\w.\- ]+/g, '_').slice(0, 120);
const zerr = (e) => e.issues.map((i) => ({ path: i.path.join('.'), message: i.message }));

export function documentsRouter(rl) {
  const r = Router({ mergeParams: true });
  const up = limiter(rl.uploadMax, rl.windowMs, 'Upload rate limit exceeded.');

  r.get('/', requirePerm('documents:read'), h(async (req, res) => {
    const { filter, sort, page, limit, skip } = parseListQuery(req.query, {
      searchFields: ['title', 'originalName'],
      filters: [{ param: 'visibility', type: 'enum', values: ['org', 'restricted', 'private'] }, { param: 'mime', type: 'string' }, { param: 'project', type: 'id' }, { param: 'uploadedBy', type: 'id' }],
      sortable: ['title', 'size', 'createdAt'], defaultSort: ['createdAt', 'desc'],
    });
    const where = { $and: [aclFilter(req.auth), filter] };
    const [docs, total] = await Promise.all([
      DocumentFile.find(where).sort(sort).skip(skip).limit(limit).select('-storedName -__v').populate('uploadedBy', 'name').lean(),
      DocumentFile.countDocuments(where),
    ]);
    res.json({ data: docs, meta: pageMeta(total, page, limit) });
  }));

  r.post('/', up, requirePerm('documents:write'), upload.single('file'), h(async (req, res) => {
    if (!req.file) throw badRequest('A "file" field is required');
    await assertTenant(req); // multipart fields are parsed only now - re-run the tenant claim check
    const meta = metaSchema.safeParse(req.body);
    if (!meta.success) throw new HttpError(400, 'VALIDATION_ERROR', 'Invalid upload fields', zerr(meta.error));
    const m = meta.data;
    const ext = path.extname(req.file.originalname).toLowerCase();
    if (!sniffOk(ext, req.file.buffer)) {
      await audit(req, 'DOCUMENT_UPLOAD_REJECTED', { status: 'denied', resource: 'document', meta: { name: safeName(req.file.originalname), reason: 'content_does_not_match_extension' } });
      throw new HttpError(415, 'CONTENT_MISMATCH', 'File content does not match its extension');
    }
    if (m.project && !(await Project.exists({ _id: m.project }))) throw badRequest('Project not found in your organization');
    if (m.allowedRoles.length && (await Role.countDocuments({ _id: { $in: m.allowedRoles } })) !== new Set(m.allowedRoles).size) throw badRequest('Unknown role in allowedRoles');

    const storedName = crypto.randomBytes(16).toString('hex');
    const target = filePath(req.auth.orgId, storedName);
    await fs.mkdir(path.dirname(target), { recursive: true });
    await fs.writeFile(target, encrypt(req.auth.orgId, req.file.buffer), { flag: 'wx', mode: 0o600 });
    const doc = await DocumentFile.create({
      title: m.title || path.basename(req.file.originalname, ext).slice(0, 200), originalName: safeName(req.file.originalname), storedName,
      mime: TYPES[ext].mime, size: req.file.size, sha256: crypto.createHash('sha256').update(req.file.buffer).digest('hex'),
      visibility: m.visibility, allowedRoles: m.allowedRoles, project: m.project, uploadedBy: req.auth.userId,
    });
    await audit(req, 'DOCUMENT_UPLOADED', { resource: 'document', resourceId: doc._id, meta: { visibility: doc.visibility, size: doc.size } });
    emitToOrg(req.auth.orgId, 'document:created', { id: doc._id, by: req.auth.userId });
    if (doc.visibility === 'restricted') {
      const users = await User.find({ role: { $in: doc.allowedRoles }, status: 'active' }).select('_id');
      notifyUsers(req.auth.orgId, users.map((u) => u._id).filter((id) => String(id) !== req.auth.userId), { type: 'document', title: 'Document shared with you', message: doc.title, data: { documentId: doc._id } }).catch(() => {});
    }
    const o = doc.toObject(); delete o.storedName; delete o.__v;
    res.status(201).json(o);
  }));

  r.get('/:id/download', validId(), requirePerm('documents:read'), h(async (req, res) => {
    const doc = await DocumentFile.findOne({ _id: req.params.id }); // tenant-scoped: other orgs' ids => null
    if (!doc) throw notFound('Document not found');
    if (!canAccess(req.auth, doc)) {
      await audit(req, 'DOCUMENT_ACCESS_DENIED', { status: 'denied', resource: 'document', resourceId: doc._id });
      throw forbidden('You do not have access to this document');
    }
    let plain;
    try { plain = decrypt(doc.org, await fs.readFile(filePath(doc.org, doc.storedName))); } // path built from DB values, never from the request
    catch { throw notFound('File content unavailable'); }
    await audit(req, 'DOCUMENT_DOWNLOADED', { resource: 'document', resourceId: doc._id });
    res.set({
      'Content-Type': doc.mime, 'Content-Length': plain.length,
      'Content-Disposition': `attachment; filename="${safeName(doc.originalName)}"`,
      'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'private, no-store',
      'Content-Security-Policy': "default-src 'none'; sandbox",
    });
    res.send(plain);
  }));

  r.patch('/:id', validId(), requirePerm('documents:write'), h(async (req, res) => {
    const p = patchSchema.safeParse(req.body);
    if (!p.success) throw new HttpError(400, 'VALIDATION_ERROR', 'Invalid body', zerr(p.error));
    const doc = await DocumentFile.findOne({ _id: req.params.id });
    if (!doc) throw notFound('Document not found');
    if (String(doc.uploadedBy) !== req.auth.userId && !isSuper(req.auth.permissions)) throw forbidden('Only the uploader or an admin can change sharing');
    if (p.data.allowedRoles && (await Role.countDocuments({ _id: { $in: p.data.allowedRoles } })) !== new Set(p.data.allowedRoles).size) throw badRequest('Unknown role in allowedRoles');
    doc.set(p.data); await doc.save();
    await audit(req, 'DOCUMENT_UPDATED', { resource: 'document', resourceId: doc._id, meta: p.data });
    res.json({ ok: true });
  }));

  r.delete('/:id', validId(), requirePerm('documents:delete'), h(async (req, res) => {
    const doc = await DocumentFile.findOne({ _id: req.params.id });
    if (!doc) throw notFound('Document not found');
    if (!canAccess(req.auth, doc)) throw forbidden('You do not have access to this document');
    await DocumentFile.deleteOne({ _id: doc._id });
    await fs.rm(filePath(doc.org, doc.storedName), { force: true });
    await audit(req, 'DOCUMENT_DELETED', { resource: 'document', resourceId: doc._id, meta: { title: doc.title } });
    emitToOrg(req.auth.orgId, 'document:deleted', { id: doc._id });
    res.json({ ok: true });
  }));

  return r;
}
