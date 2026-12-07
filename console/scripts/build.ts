import { cpSync, existsSync, rmSync, writeFileSync } from "node:fs";
import { brotliCompressSync, constants as zlibConstants } from "node:zlib";
import tailwind from "bun-plugin-tailwind";

if (existsSync("./dist")) {
  rmSync("./dist", { recursive: true, force: true });
}

// W979 (item 155): `lucide-animated` ships all of its icons in one file and leaves its
// top-level `forwardRef` calls unannotated, so the bundler kept every icon (525 KB) for
// the four the Overview uses. Marking them pure and dropping the `displayName`
// assignments lets it drop the rest. Fail the build if the file format changes.
const pureLucideAnimated: Bun.BunPlugin = {
  name: "pure-lucide-animated",
  setup(build) {
    build.onLoad({ filter: /lucide-animated\/dist\/index\.js$/ }, async ({ path }) => {
      const source = await Bun.file(path).text();
      let calls = 0;
      const contents = source
        .replace(/= (forwardRef\d*)\(/g, (_, name: string) => {
          calls += 1;
          return `= /* @__PURE__ */ ${name}(`;
        })
        .replace(/^\w+\.displayName = "[^"]*";$/gm, "");
      if (calls < 100 || /\.displayName =/.test(contents)) {
        throw new Error(`lucide-animated changed shape (${calls} forwardRef calls)`);
      }
      return { loader: "js", contents };
    });
  },
};

const result = await Bun.build({
  entrypoints: ["./index.html"],
  outdir: "./dist",
  publicPath: "/",
  minify: true,
  // W707: route page modules load on demand (router.tsx).
  splitting: true,
  // W683: without this the bundle ships React's development build (jsxDEV, warnings).
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  plugins: [tailwind, pureLucideAnimated],
});

if (!result.success) {
  for (const log of result.logs) {
    console.error(log);
  }
  process.exit(1);
}

for (const output of result.outputs) {
  if (!/\.(js|css)$/.test(output.path)) continue;
  const text = await output.text();
  // W683: fail the build rather than ship React's development runtime.
  if (output.path.endsWith(".js") && text.includes("jsxDEV")) {
    console.error(`${output.path} contains the React development runtime`);
    process.exit(1);
  }
  // W683: the Console is reached over SSH tunnels without a compressing proxy.
  // Pre-compress both Brotli and gzip, keeping a sidecar only when strictly smaller.
  const rawBytes = Buffer.from(text, "utf8");
  const gz = Bun.gzipSync(rawBytes, { level: 9 });
  if (gz.byteLength < rawBytes.byteLength) {
    writeFileSync(`${output.path}.gz`, gz);
  }
  const br = brotliCompressSync(rawBytes, {
    params: {
      [zlibConstants.BROTLI_PARAM_QUALITY]: 11,
      [zlibConstants.BROTLI_PARAM_MODE]: zlibConstants.BROTLI_MODE_TEXT,
    },
  });
  if (br.byteLength < rawBytes.byteLength) {
    writeFileSync(`${output.path}.br`, br);
  }
}

if (existsSync("./public")) {
  cpSync("./public", "./dist", { recursive: true });
}
