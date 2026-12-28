import { QuartzPluginData } from "../plugins/vfile"
import attack from "./attack.json"

export type Technique = { id: string; name: string; tactics: number[]; url: string }

export const tactics: string[] = attack.tactics
export const attackVersion: string = attack.version
const catalog = attack.techniques as unknown as Record<string, [string, number[]]>

export const PROJECTS = "Engineering-Projects"
/** The page that lists every write-up, content/Write-ups.md */
export const WRITE_UPS = "Write-ups"

/** First part of the address, e.g. "Network-Forensics". Picks the label and the filter. */
export function areaOf(slug: string): string {
  return slug.split("/")[0]
}

export function areaLabel(area: string): string {
  return area === PROJECTS ? "Project" : area.replaceAll("-", " ")
}

export function text(file: QuartzPluginData, key: string): string | undefined {
  const value = file.frontmatter?.[key]
  return typeof value === "string" && value.trim() !== "" ? value : undefined
}

export function list(file: QuartzPluginData, key: string): string[] {
  const value = file.frontmatter?.[key]
  if (Array.isArray(value)) return value.map(String)
  return typeof value === "string" ? value.split(",").map((v) => v.trim()) : []
}

/** Techniques from the `attack` list in the frontmatter, or every ID in the text when there is none. */
export function techniquesOf(file: QuartzPluginData): Technique[] {
  const listed = list(file, "attack")
  const found = listed.length > 0 ? listed : (file.text?.match(/\bT\d{4}(?:\.\d{3})?\b/g) ?? [])
  return [...new Set(found)]
    .filter((id) => catalog[id])
    .map((id) => ({
      id,
      name: catalog[id][0],
      tactics: catalog[id][1],
      url: `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`,
    }))
}

/** Frontmatter lines written as "Label | text" */
export function pairs(file: QuartzPluginData, key: string): [string, string][] {
  const value = file.frontmatter?.[key]
  if (!Array.isArray(value)) return []
  return value.map((line) => {
    const [label, ...rest] = String(line).split("|")
    return [label.trim(), rest.join("|").trim()]
  })
}

export function shortTitle(file: QuartzPluginData): string {
  return text(file, "short") ?? file.frontmatter?.title ?? ""
}

export function published(file: QuartzPluginData): Date | undefined {
  return file.dates?.published ?? file.dates?.created
}

export function readableDay(date: Date | undefined, lang = "en-GB"): string {
  return date
    ? date.toLocaleDateString(lang, {
        day: "numeric",
        month: "short",
        year: "numeric",
        timeZone: "UTC",
      })
    : ""
}

export function isoDay(date: Date | undefined): string {
  return date ? date.toISOString().slice(0, 10) : ""
}

/** Every page except the home page, the list of write-ups, folder pages and tag pages, newest first. */
export function recordsIn(allFiles: QuartzPluginData[]): QuartzPluginData[] {
  return allFiles
    .filter(
      (f) =>
        f.slug && f.slug !== WRITE_UPS && !f.slug.endsWith("index") && !f.slug.startsWith("tags/"),
    )
    .sort((a, b) => (published(b)?.getTime() ?? 0) - (published(a)?.getTime() ?? 0))
}

/** Projects follow their `order` number, a page without one comes first because it is the newest. */
export function projectsIn(allFiles: QuartzPluginData[]): QuartzPluginData[] {
  const order = (f: QuartzPluginData) => Number(f.frontmatter?.order ?? 0)
  return recordsIn(allFiles)
    .filter((f) => areaOf(f.slug!) === PROJECTS)
    .sort((a, b) => order(a) - order(b))
}

export function investigationsIn(allFiles: QuartzPluginData[]): QuartzPluginData[] {
  return recordsIn(allFiles).filter((f) => areaOf(f.slug!) !== PROJECTS)
}
