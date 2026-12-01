# Scalar Tech Media — Website Redesign

A complete, locally runnable redesign of the **Scalar Tech Media** corporate website built with **HTML5**, **CSS3**, **Tailwind CSS v4**, **Vanilla JavaScript (ES Modules)**, and **Vite**.

## Brand & Content Fidelity

- **Colour Palette**: Derived directly from Scalar Tech Media's official logo and existing design system (`#194965` Scalar Navy Blue, `#113346` Deep Navy, `#EEF2F4` Blue Tint, `#FFFFFF` Paper, `#F6F5F2` Warm Off-White, `#0D1220` Ink, `#0B0E16` Footer/Void).
- **Typography**: `Fraunces` (editorial display serif) paired with `Inter` (body, UI, and tracked uppercase labels).
- **Verified Company Content**: All services (19 offerings across Technology, Digital Marketing, and Media), case studies (`MidTown Fitness`, `Saqi Restaurant`, `Neral Property`, `SoulCraft Psychology`), 4-step process (`Concept`, `Prototype`, `Development`, `Launch`), 14 named clients, 4 client testimonials, 3 blog insights, and Mumbai contact details are sourced from `scalartechmedia.com`.
- **Contact Form Mode**: The contact form performs full frontend validation and runs in **frontend demonstration mode** (it does not pretend messages were sent to a backend server; instead it generates ready-to-send `mailto:` and WhatsApp links).

## Project Structure

```text
scalar-tech-media/
├── index.html
├── package.json
├── vite.config.js
├── README.md
└── src/
    ├── main.js
    ├── style.css
    ├── assets/
    │   ├── logo/
    │   │   ├── scalar-logo.png
    │   │   └── scalar-logo-official.jpg
    │   ├── images/
    │   └── icons/
    ├── data/
    │   └── scalarData.js
    └── js/
        ├── animations.js
        ├── interactions.js
        ├── navigation.js
        └── renderers.js
```

## Prerequisites

- **Node.js (v20+ LTS recommended)** and **npm**
  - Verify installation:
    ```bash
    node --version
    npm --version
    ```
  - If Node.js is not installed on your system, install the official Windows LTS version from https://nodejs.org/ (or via `winget install OpenJS.NodeJS.LTS`).

## Running Locally in Visual Studio Code

1. Open the `scalar-tech-media` folder in Visual Studio Code.
2. Open the integrated terminal (`Ctrl + \``) and install dependencies:
   ```bash
   npm install
   ```
3. Start the local Vite development server:
   ```bash
   npm run dev
   ```
   *(On Windows PowerShell, if script execution policy blocks `npm.ps1`, run `npm.cmd install` and `npm.cmd run dev` instead.)*
4. Open the local URL shown in the terminal (by default `http://localhost:5173`) in your browser.

### Additional Scripts

- Build production bundle locally into `dist/`:
  ```bash
  npm run build
  ```
- Preview the local production build:
  ```bash
  npm run preview
  ```
