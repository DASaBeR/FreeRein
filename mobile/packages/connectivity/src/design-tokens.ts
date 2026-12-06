/**
 * FreeRein Warm Light-First Design System Tokens.
 * Shared across the React Native Android app and PC Companion web interface so both platforms
 * maintain identical semantic tokens, spacing, radii, typography hierarchy, and WCAG 2.2 AA contrast.
 */
export const FREEREIN_COLORS = {
  // Foundation (light-first warm stone surfaces)
  bgMain: '#F7F4EE',
  surfacePrimary: '#FFFFFF',
  surfaceSecondary: '#EEE9E1',
  textPrimary: '#302E2B',
  textSecondary: '#716B64',
  border: '#E5DED4',
  borderStrong: '#D3C9BC',

  // Primary identity (jade)
  jade: '#276B58',
  jadeHover: '#1F594A',
  jadeSoft: '#E7F1EC',
  jadeTextOnFill: '#FFFFFF',

  // Secondary accents (coral & lilac — used sparingly for emphasis)
  coral: '#D96F55',
  coralText: '#A94835', // WCAG AA >= 4.5:1 on #FFFFFF and #FBECE6
  coralSoft: '#FBECE6',
  lilac: '#8B78B5',
  lilacText: '#5C4B84', // WCAG AA >= 4.5:1 on #FFFFFF and #F0ECF7
  lilacSoft: '#F0ECF7',

  // Semantic colors
  success: '#287A58',
  successSoft: '#E6F2EC',
  warning: '#9A641F',
  warningSoft: '#FBF1E1',
  error: '#B64D48',
  errorSoft: '#FAEAEA',
  info: '#35666E',
  infoSoft: '#E8F1F2',

  // Terminal / Activity surface (warm graphite)
  terminalBg: '#292B27',
  terminalSurface: '#323530',
  terminalBorder: '#43463F',
  terminalTextPrimary: '#F3EEE5',
  terminalTextSecondary: '#B9B0A3',
  terminalJade: '#6DC4A4',
  terminalCoral: '#E8957E',
  terminalAmber: '#E7BD73',
  terminalLilac: '#BCAEE0',
  terminalCyan: '#83C3C9',
  terminalError: '#EC8D88',
} as const;

export const FREEREIN_SPACING = {
  xs: 4,
  sm: 8,
  md: 12,
  lg: 16,
  xl: 24,
  xxl: 32,
} as const;

export const FREEREIN_RADIUS = {
  sm: 6,
  md: 10,
  lg: 14,
  pill: 999,
} as const;

export const FREEREIN_TYPOGRAPHY = {
  display: {fontSize: 24, lineHeight: 30, fontWeight: '700' as const},
  heading: {fontSize: 18, lineHeight: 24, fontWeight: '700' as const},
  subheading: {fontSize: 15, lineHeight: 20, fontWeight: '600' as const},
  body: {fontSize: 14, lineHeight: 20, fontWeight: '400' as const},
  caption: {fontSize: 12, lineHeight: 16, fontWeight: '500' as const},
  mono: {fontSize: 12.5, lineHeight: 18, fontWeight: '400' as const},
} as const;

/** Parses a 6-digit hex color (#RRGGBB) into relative sRGB luminance (WCAG 2.2 formula). */
export function relativeLuminance(hex: string): number {
  const clean = hex.replace('#', '').trim();
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) {
    throw new Error(`Invalid hex color: ${hex}`);
  }
  const channels = [0, 2, 4].map(i => {
    const srgb = parseInt(clean.slice(i, i + 2), 16) / 255;
    return srgb <= 0.04045 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * channels[0]! + 0.7152 * channels[1]! + 0.0722 * channels[2]!;
}

/** Computes WCAG 2.2 contrast ratio (1..21) between two hex colors. */
export function contrastRatio(foregroundHex: string, backgroundHex: string): number {
  const l1 = relativeLuminance(foregroundHex);
  const l2 = relativeLuminance(backgroundHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

