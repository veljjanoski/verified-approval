// Runs tuf-js, unchanged, on every case. Started by ../tuf_clients.py.
// arguments: folder that holds node_modules, base URL, folder with the cases
import { createRequire } from "node:module";
import fs from "node:fs";
import path from "node:path";

const [, , modules, url, cases] = process.argv;
const require = createRequire(path.join(modules, "x.js"));
const { Updater } = require("tuf-js");
const pkg = JSON.parse(fs.readFileSync(path.join(modules, "node_modules/tuf-js/package.json")));
console.log(`tuf-js ${pkg.version}, node ${process.version}`);

for (const id of fs.readdirSync(cases).sort()) {
  const work = fs.mkdtempSync(path.join(path.dirname(cases), "js-"));
  fs.copyFileSync(path.join(cases, id, "1.root.json"), path.join(work, "root.json"));
  let result;
  try {
    const u = new Updater({
      metadataDir: work, metadataBaseUrl: `${url}/${id}`, targetDir: work, targetBaseUrl: `${url}/${id}`,
      config: { prefixTargetsWithHash: false, fetchRetry: false },
    });
    await u.refresh();
    const file = await u.downloadTarget(await u.getTargetInfo("app"));
    result = fs.readFileSync(file, "utf8") === "the real app" ? "installed" : "WRONG FILE";
  } catch (e) {
    result = `refused (${e.name}: ${e.message})`;
  }
  console.log(`${id}\t${result.replace(/\s+/g, " ").slice(0, 160)}`);
}
