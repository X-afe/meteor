// SPDX-License-Identifier: MPL-2.0

import type { UserRole } from '../types/meteor';

export function normalizeRole(raw: unknown): UserRole {
  const value = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (value === 'admin') return 'admin';
  if (value === 'operator') return 'operator';
  return 'viewer';
}

export function canView(role: UserRole | null | undefined, authRequired: boolean): boolean {
  if (!authRequired) return true;
  return role === 'viewer' || role === 'operator' || role === 'admin';
}

export function canOperate(role: UserRole | null | undefined, authRequired: boolean): boolean {
  if (!authRequired) return true;
  return role === 'operator' || role === 'admin';
}

export function canAdmin(role: UserRole | null | undefined, authRequired: boolean): boolean {
  if (!authRequired) return true;
  return role === 'admin';
}

export function roleBadgeLabel(role: UserRole): string {
  switch (role) {
    case 'admin':
      return 'ADMIN';
    case 'operator':
      return 'OPERATOR';
    case 'viewer':
      return 'VIEWER';
  }
}

export function rolePermissionHint(role: UserRole | null | undefined, authRequired: boolean): string {
  if (!authRequired) {
    return 'Local operator mode (auth disabled)';
  }
  if (role === 'admin') {
    return 'Full administrative, C2, and Purple Team response permissions';
  }
  if (role === 'operator') {
    return 'C2 execution control and Triage / Containment permissions';
  }
  return 'Read-only telemetry access (operator or admin role required for C2 and response actions)';
}
