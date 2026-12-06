# FreeRein Brand Kit

Official visual identity and production brand assets for **FreeRein** — *Freedom to control. Power to guide.*

## Folder Structure

| Folder | Contents | Primary Usage |
|---|---|---|
| `logo/primary/` | Horizontal primary lockup (`SVG`, `PNG`) & compact `@2x` nav logo | Web headers, READMEs, navigation bars |
| `logo/stacked/` | Centered stacked lockup (`SVG`, `PNG`) | Centered hero layouts, slides, marketing |
| `logo/symbol/` | Standalone `#276B58` symbol (`SVG`, `PNG`) | App marks, UI badges, avatars |
| `logo/light/` | Horizontal & stacked lockups tuned for Warm Ivory / White | Light-surface documents & pages |
| `logo/dark/` | Bright Jade `#6DC4A4` + Warm Off-White `#F3EEE5` lockups & symbol | Warm Graphite `#292B27` dark surfaces & GitHub dark mode |
| `logo/monochrome/` | Single-color dark (`#302E2B`) & white (`#FFFFFF`) variants | Badges, overlays, print, single-color UI marks |
| `app-icons/` | `icon-1024` down to `favicon-16`, `apple-touch-icon`, `favicon.ico`, `favicon.svg` | PC Companion web dashboard, PWA, Windows executable icon |
| `app-icons/android-adaptive/` | `ic_launcher_foreground.png` (66% safe zone) & `ic_launcher_background.png` | Android API 26+ adaptive launcher icons |
| `github/` | `github-banner.png` (`1280 × 640`) | Repository hero banner in root `README.md` |
| `social/` | `profile-avatar.png` (`512 × 512`), `og-preview.png` (`1200 × 630`) | GitHub org/repo social preview & avatars |
| `documentation/` | `documentation-logo.svg` & `.png` (`582 × 160`) | Documentation headers (`docs/README.md`) |
| `brand-elements/` | `brand-pattern.svg` & `.png` (`1600 × 900`) | Subtle geometric background pattern for docs & marketing |

## Color Tokens

- **Primary:** Warm Ivory `#F7F4EE` · Jade Green `#276B58` · Deep Jade `#1F594A` · Soft Jade `#E7F1EC` · Bright Jade (dark surface) `#6DC4A4`
- **Accents:** Coral `#D96F55` · Dark Coral `#A94835` · Soft Coral `#FBECE6` · Muted Lilac `#8B78B5` · Dark Lilac `#5C4B84` · Soft Lilac `#F0ECF7`
- **Neutrals:** Pure White `#FFFFFF` · Warm Stone `#EEE9E1` · Border `#E5DED4` · Primary Text `#302E2B` · Secondary Text `#716B64` · Warm Graphite `#292B27` · Warm Off-White `#F3EEE5`

## Where Assets Are Integrated in This Repo

- **GitHub README:** [README.md](../../../README.md) uses `github/github-banner.png`.
- **Documentation:** [docs/README.md](../../README.md) uses theme-aware `documentation/documentation-logo.svg` (light) and `logo/dark/freerein-logo-dark-horizontal.svg` (dark).
- **PC Companion Dashboard & Executable:** `src/FreeRein.Companion/wwwroot/` includes `favicon.ico`, `favicon.svg`, `favicon-16/32/48.png`, `apple-touch-icon.png`, `icon-192/512.png`, `manifest.webmanifest`, and `brand/freerein-symbol-mono-white.svg`; `FreeRein.Companion.csproj` sets `<ApplicationIcon>wwwroot\favicon.ico</ApplicationIcon>`.
- **Android Mobile App:** `mobile/app/android/app/src/main/res/` uses adaptive icon XMLs (`mipmap-anydpi-v26/ic_launcher*.xml`, `values/colors.xml` `#276B58`) plus density-scaled `ic_launcher.png`, `ic_launcher_round.png`, and `ic_launcher_foreground.png` across `mdpi`–`xxxhdpi`; `mobile/app/App.tsx` renders `mobile/app/src/assets/freerein-mark-white.png` in the top header.

