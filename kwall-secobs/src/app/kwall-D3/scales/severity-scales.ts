import { SeverityLevel } from '../../shared/components/severity-badge.component';

/** Colorblind-safe severity palette (paired with icon + text in UI components). */
export const SEVERITY_COLORS: Readonly<Record<SeverityLevel, string>> = {
  trace: '#6b7280',
  info: '#0284c7',
  low: '#0d9488',
  medium: '#d97706',
  high: '#ea580c',
  critical: '#b91c1c',
};
