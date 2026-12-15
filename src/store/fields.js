// Field allow-lists for the database layer. Only these keys can ever be written,
// so a stray or malicious key can't become a column name or a MongoDB operator (A03).
export const USER_FIELDS = ['email', 'name', 'role', 'active', 'passwordHash', 'mustChangePassword', 'failedLogins', 'lockedUntil', 'createdAt', 'passwordChangedAt', 'lastLoginAt'];
export const STUDENT_FIELDS = ['roll', 'name', 'email', 'phone', 'dob', 'gender', 'courseId', 'year', 'status', 'gpa', 'address', 'guardian', 'enrolled', 'createdAt', 'updatedAt', 'createdBy', 'updatedBy'];
export const COURSE_FIELDS = ['code', 'name', 'dept', 'years', 'seats', 'fee'];

export const pick = (obj, fields) =>
  Object.fromEntries(fields.filter(k => obj?.[k] !== undefined).map(k => [k, obj[k]]));

// Make user text safe to use as a literal inside a regex (search box).
export const escapeRegex = s => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
