import { copyFileSync, mkdirSync } from "node:fs";

const output = new URL("../lib/", import.meta.url);
mkdirSync(output, { recursive: true });
copyFileSync(new URL("../src/credential-refs.js", import.meta.url), new URL("credentials.js", output));
