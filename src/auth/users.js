import { hashPassword, verifyPassword, burnPasswordCheck, checkPasswordPolicy, PASSWORD_MIN_LENGTH } from '../crypto/password.js';

export function normalizeEmail(email) {
  return String(email ?? '').trim().toLowerCase();
}

export function isValidEmail(email) {
  const value = normalizeEmail(email);
  return value.length > 3 && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

export function validateName(name) {
  const value = String(name ?? '').trim();
  if (!value) return '请输入姓名';
  if (value.length > 80) return '姓名不能超过 80 个字符';
  return null;
}

export class UserError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'UserError';
    this.code = code;
  }
}

/** 是否为管理员。 */
export function isAdmin(user) {
  return Boolean(user && user.role === 'admin' && !user.disabled);
}

export function findUserByEmail(store, email) {
  const normalized = normalizeEmail(email);
  return store.findOne('users', (user) => user.email === normalized);
}

/**
 * 创建用户。校验失败时抛出 UserError。
 */
export async function createUser(store, input) {
  const email = normalizeEmail(input.email);
  if (!isValidEmail(email)) throw new UserError('invalid_email', '请输入有效的邮箱地址');
  const nameError = validateName(input.name);
  if (nameError) throw new UserError('invalid_name', nameError);
  const passwordError = checkPasswordPolicy(input.password);
  if (passwordError) throw new UserError('weak_password', passwordError);
  if (findUserByEmail(store, email)) throw new UserError('email_taken', '该邮箱已注册，请直接登录');
  const passwordHash = await hashPassword(String(input.password));
  const user = store.insert('users', {
    email,
    emailVerified: input.emailVerified ?? true,
    name: String(input.name).trim(),
    picture: null,
    passwordHash,
    disabled: false,
    // 角色：user（普通用户）或 admin（管理员，可访问 /admin 管理后台）
    role: input.role === 'admin' ? 'admin' : 'user',
  });
  return user;
}

/**
 * 校验邮箱 + 密码。成功返回用户，失败返回 null（并执行等耗时校验）。
 */
export async function verifyUserCredentials(store, email, password) {
  const user = findUserByEmail(store, email);
  if (!user || !user.passwordHash || user.disabled) {
    await burnPasswordCheck(password ?? '');
    return null;
  }
  const ok = await verifyPassword(password ?? '', user.passwordHash);
  return ok ? user : null;
}
