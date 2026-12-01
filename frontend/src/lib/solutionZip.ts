import { api } from "../api/client";

const isZip = (f: File) => /\.(zip|nupkg)$/i.test(f.name);
// RPA exports are text (XML or JSON) and travel in a small wrapper so the backend can tell what they are.
const RPA_TEXT = /\.(xaml|bot|atmx|bprelease|bpobject|bpprocess|xml)$/i;

export async function toBase64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

/** `warnings` name files from which nothing was scanned; show them so that they cannot be mistaken for a clean result. */
export type Expanded = { files: File[]; notes: string[]; warnings: string[] };

/** Keep .json files as they are; read each Power Platform solution .zip on the backend and return its cloud flows and model-driven components as .json files. */
export async function expandUploads(list: File[]): Promise<Expanded> {
  const files: File[] = [];
  const notes: string[] = [];
  const warnings: string[] = [];
  for (const f of list) {
    const name = f.name.toLowerCase();
    if (name.endsWith(".json")) { files.push(f); continue; }
    if (RPA_TEXT.test(f.name)) {
      const text = await f.text();
      files.push(new File([JSON.stringify({ format: "rpa-file", name: f.name, text })], f.name, { type: "application/json" }));
      continue;
    }
    if (!isZip(f)) {
      warnings.push(`${f.name}: this type of file is not supported, so it was NOT scanned. See Help Hint for the files to use.`);
      continue;
    }
    try {
      const got = await api.extractSolution(f.name, await toBase64(f));
      got.flows.forEach((x) => files.push(new File([JSON.stringify(x.content)], x.filename, { type: "application/json" })));
      const left = got.skipped.length ? ` Not analysed: ${got.skipped.slice(0, 3).map((s) => `${s.file} (${s.reason})`).join("; ")}${got.skipped.length > 3 ? ` and ${got.skipped.length - 3} more` : ""}.` : "";
      if (got.flows.length === 0) warnings.push(`${f.name}: ${got.warning ?? "nothing could be read, so nothing in it was scanned."}${left}`);
      else notes.push(`${f.name}: ${got.flows.length} file(s) read.${left}`);
    } catch (e) {
      warnings.push(`${f.name}: ${(e as Error).message} Nothing in it was scanned.`);
    }
  }
  return { files, notes, warnings };
}
