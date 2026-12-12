import { z } from 'zod';
import { HttpError } from './errors.js';

// Strip HTML tag delimiters from free text (defence in depth; React also escapes on output).
export const text = (max = 200) =>
  z.string().trim().min(1).max(max).transform((s) => s.replace(/[<>]/g, ''));
export const optText = (max = 500) =>
  z.string().trim().max(max).transform((s) => s.replace(/[<>]/g, ''));
export const objectId = z.string().regex(/^[a-f\d]{24}$/i, 'Invalid id');
export const email = z.string().trim().toLowerCase().email().max(254);
export const password = z
  .string()
  .min(10, 'Password must be at least 10 characters')
  .max(128)
  .regex(/[a-z]/, 'Needs a lowercase letter')
  .regex(/[A-Z]/, 'Needs an uppercase letter')
  .regex(/\d/, 'Needs a digit');

/** Parse req.body with a STRICT schema: unknown keys (mass-assignment e.g. "org", "role") => 400. */
export const validate = (schema) => (req, _res, next) => {
  const r = schema.safeParse(req.body ?? {});
  if (!r.success) {
    return next(
      new HttpError(400, 'VALIDATION_ERROR', 'Invalid request body', r.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })))
    );
  }
  req.body = r.data;
  next();
};

export const validId = (name = 'id') => (req, _res, next) => {
  if (!/^[a-f\d]{24}$/i.test(req.params[name] || '')) return next(new HttpError(400, 'BAD_ID', `Invalid ${name}`));
  next();
};
