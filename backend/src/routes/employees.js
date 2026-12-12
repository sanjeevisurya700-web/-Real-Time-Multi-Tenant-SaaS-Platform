import { z } from 'zod';
import { Employee } from '../models/index.js';
import { has } from '../permissions.js';
import { forbidden } from '../utils/errors.js';
import { email, optText, text } from '../utils/validate.js';
import { crudRouter } from './crud.js';

const base = {
  name: text(120), email, phone: optText(30), department: text(80), position: text(80),
  status: z.enum(['active', 'on_leave', 'terminated']), hireDate: z.coerce.date(),
  salary: z.number().min(0).max(1e9), skills: z.array(text(40)).max(30),
};
const createSchema = z.object({
  name: base.name, email: base.email, department: base.department, position: base.position,
  phone: base.phone.optional(), status: base.status.optional(), hireDate: base.hireDate.optional(),
  salary: base.salary.optional(), skills: base.skills.optional(),
}).strict();
const updateSchema = z.object(base).partial().strict();

export const employeesRouter = () =>
  crudRouter({
    Model: Employee, name: 'employee', perm: 'employees', createSchema, updateSchema,
    list: {
      searchFields: ['name', 'email', 'position', 'department', 'skills'],
      filters: [
        { param: 'department', type: 'string' },
        { param: 'status', type: 'enum', values: ['active', 'on_leave', 'terminated'] },
        { param: 'hiredAfter', field: 'hireDate', type: 'date', op: 'gte' },
        { param: 'hiredBefore', field: 'hireDate', type: 'date', op: 'lte' },
        { param: 'minSalary', field: 'salary', type: 'number', op: 'gte' },
        { param: 'maxSalary', field: 'salary', type: 'number', op: 'lte' },
        { param: 'skill', field: 'skills', type: 'string' },
      ],
      sortable: ['name', 'department', 'position', 'hireDate', 'salary', 'createdAt'],
      defaultSort: ['name', 'asc'],
    },
    hooks: {
      // Field-level security: salary is only visible/editable with employees:salary.
      serialize: (req, o) => { if (!has(req.auth.permissions, 'employees:salary')) delete o.salary; return o; },
      beforeSave: (req, data) => {
        if (data.salary !== undefined && !has(req.auth.permissions, 'employees:salary')) throw forbidden('Missing permission to set salary', 'MISSING_PERMISSION');
        return data;
      },
    },
  });
