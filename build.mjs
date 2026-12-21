import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL(".", import.meta.url));
const requiredFiles = [
  "server.mjs",
  "public/index.html",
  "public/styles.css",
  "public/app.js",
  "public/favicon.svg",
  "node_modules/ssh2/package.json",
  "node_modules/ws/package.json",
  "node_modules/@xterm/xterm/lib/xterm.js",
  "node_modules/@xterm/xterm/css/xterm.css",
  "node_modules/@xterm/addon-fit/lib/addon-fit.js"
];

for (const file of requiredFiles) {
  if (!existsSync(join(root, file))) {
    console.error(`Missing required file: ${file}`);
    console.error("Run npm install before npm run build.");
    process.exit(1);
  }
}

for (const file of ["server.mjs", "public/app.js"]) {
  execFileSync(process.execPath, ["--check", join(root, file)], { stdio: "inherit" });
}

console.log("PaX WebSSH build check passed.");
console.log("Static assets and terminal dependencies are ready.");
