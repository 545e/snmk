import { readFileSync, writeFileSync } from "node:fs";

const packages = ["lucide", "@turf/bearing", "@turf/distance", "@turf/helpers", "@turf/invariant", "tailwindcss"];
const notices = packages.map(name => {
  const dir = "node_modules/" + name;
  const meta = JSON.parse(readFileSync(dir + "/package.json", "utf8"));
  return name + " " + meta.version + "\n\n" + readFileSync(dir + "/LICENSE", "utf8").trim();
});
writeFileSync("../web/static/integration-licenses.txt", notices.join("\n\n") + "\n");
