import mongoose, { Schema } from 'mongoose';
import { tenantPlugin } from './plugins/tenant.js';

const opts = { timestamps: true };
const oid = (ref, extra = {}) => ({ type: Schema.Types.ObjectId, ref, ...extra });

/* Organization (the tenant itself - not tenant-scoped) */
const orgSchema = new Schema(
  { name: { type: String, required: true, maxlength: 120 }, slug: { type: String, required: true, unique: true, lowercase: true }, status: { type: String, enum: ['active', 'suspended'], default: 'active' } },
  opts
);
export const Organization = mongoose.model('Organization', orgSchema);

/* Role: permissions are defined per organization */
const roleSchema = new Schema(
  { name: { type: String, required: true, maxlength: 60 }, description: { type: String, maxlength: 300, default: '' }, permissions: [String], isSystem: { type: Boolean, default: false } },
  opts
);
roleSchema.plugin(tenantPlugin);
roleSchema.index({ org: 1, name: 1 }, { unique: true });
export const Role = mongoose.model('Role', roleSchema);

/* User */
const userSchema = new Schema(
  {
    name: { type: String, required: true, maxlength: 120 },
    email: { type: String, required: true, lowercase: true, trim: true },
    passwordHash: { type: String, required: true, select: false },
    role: oid('Role', { required: true }),
    status: { type: String, enum: ['active', 'suspended'], default: 'active' },
    failedLogins: { type: Number, default: 0 },
    lockUntil: Date,
    lastLoginAt: Date,
    passwordChangedAt: Date,
  },
  opts
);
userSchema.plugin(tenantPlugin);
userSchema.index({ org: 1, email: 1 }, { unique: true });
export const User = mongoose.model('User', userSchema);

/* Session: one per login; the access token carries its id (sid) so revocation is immediate */
const sessionSchema = new Schema(
  {
    user: oid('User', { required: true, index: true }),
    refreshHash: { type: String, required: true },
    prevHashes: [String], // rotated-out hashes -> presenting one again = token theft/reuse
    ip: String,
    userAgent: String,
    lastUsedAt: Date,
    expiresAt: { type: Date, required: true },
    absoluteExpiresAt: { type: Date, required: true },
    revokedAt: Date,
    revokedReason: String,
  },
  opts
);
sessionSchema.plugin(tenantPlugin);
export const Session = mongoose.model('Session', sessionSchema);

/* Employee */
const employeeSchema = new Schema(
  {
    name: { type: String, required: true, maxlength: 120 },
    email: { type: String, required: true, lowercase: true, maxlength: 254 },
    phone: { type: String, maxlength: 30 },
    department: { type: String, required: true, maxlength: 80 },
    position: { type: String, required: true, maxlength: 80 },
    status: { type: String, enum: ['active', 'on_leave', 'terminated'], default: 'active' },
    hireDate: { type: Date, default: Date.now },
    salary: { type: Number, min: 0, default: 0 },
    skills: [{ type: String, maxlength: 40 }],
    createdBy: oid('User'),
  },
  opts
);
employeeSchema.plugin(tenantPlugin);
employeeSchema.index({ org: 1, department: 1, status: 1 });
employeeSchema.index({ org: 1, email: 1 }, { unique: true });
export const Employee = mongoose.model('Employee', employeeSchema);

/* Project */
const projectSchema = new Schema(
  {
    name: { type: String, required: true, maxlength: 120 },
    description: { type: String, maxlength: 2000, default: '' },
    status: { type: String, enum: ['planning', 'active', 'on_hold', 'completed'], default: 'planning' },
    owner: oid('User'),
    members: [oid('User')],
    budget: { type: Number, min: 0, default: 0 },
    startDate: Date,
    endDate: Date,
    tags: [{ type: String, maxlength: 40 }],
    createdBy: oid('User'),
  },
  opts
);
projectSchema.plugin(tenantPlugin);
projectSchema.index({ org: 1, status: 1 });
export const Project = mongoose.model('Project', projectSchema);

/* Financial record */
const financeSchema = new Schema(
  {
    type: { type: String, enum: ['income', 'expense'], required: true },
    category: { type: String, required: true, maxlength: 80 },
    description: { type: String, maxlength: 500, default: '' },
    amount: { type: Number, required: true, min: 0 },
    currency: { type: String, default: 'USD', maxlength: 3 },
    date: { type: Date, default: Date.now },
    status: { type: String, enum: ['pending', 'approved', 'rejected'], default: 'pending' },
    project: oid('Project'),
    createdBy: oid('User'),
    decidedBy: oid('User'),
    decidedAt: Date,
  },
  opts
);
financeSchema.plugin(tenantPlugin);
financeSchema.index({ org: 1, type: 1, status: 1, date: -1 });
export const FinancialRecord = mongoose.model('FinancialRecord', financeSchema);

/* Document metadata (bytes live encrypted on disk, outside any web root) */
const documentSchema = new Schema(
  {
    title: { type: String, required: true, maxlength: 200 },
    originalName: { type: String, required: true, maxlength: 255 },
    storedName: { type: String, required: true }, // random hex; never client-controlled
    mime: { type: String, required: true },
    size: { type: Number, required: true },
    sha256: String,
    visibility: { type: String, enum: ['org', 'restricted', 'private'], default: 'org' },
    allowedRoles: [oid('Role')],
    project: oid('Project'),
    uploadedBy: oid('User', { required: true }),
  },
  opts
);
documentSchema.plugin(tenantPlugin);
export const DocumentFile = mongoose.model('Document', documentSchema);

/* Notification */
const notificationSchema = new Schema(
  {
    user: oid('User', { required: true, index: true }),
    type: { type: String, default: 'info' },
    title: { type: String, required: true },
    message: String,
    data: Schema.Types.Mixed,
    readAt: Date,
  },
  opts
);
notificationSchema.plugin(tenantPlugin);
export const Notification = mongoose.model('Notification', notificationSchema);

/* Audit log: append-only (updates / deletes are rejected at the ODM layer) */
const auditSchema = new Schema(
  {
    action: { type: String, required: true, index: true },
    status: { type: String, enum: ['success', 'denied', 'failure'], default: 'success' },
    actor: oid('User'),
    actorEmail: String,
    resource: String,
    resourceId: String,
    ip: String,
    userAgent: String,
    meta: Schema.Types.Mixed,
  },
  { timestamps: { createdAt: true, updatedAt: false } }
);
auditSchema.plugin(tenantPlugin);
auditSchema.index({ org: 1, createdAt: -1 });
const immutable = () => new Error('Audit logs are append-only');
auditSchema.pre(['updateOne', 'updateMany', 'findOneAndUpdate', 'findOneAndReplace', 'replaceOne', 'deleteOne', 'deleteMany', 'findOneAndDelete'], function (next) {
  next(immutable());
});
export const AuditLog = mongoose.model('AuditLog', auditSchema);
