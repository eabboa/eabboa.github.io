import { QuartzPluginData } from "../plugins/vfile"
import attack from "./attack.json"
import { Hit, Trail } from "./trails"

export type { Trail }
export type Technique = { id: string; name: string; tactics: number[]; url: string }

export const tactics: string[] = attack.tactics
export const attackVersion: string = attack.version
const catalog = attack.techniques as unknown as Record<string, [string, number[]]>

export const PROJECTS = "Engineering-Projects"

/** First part of the address, e.g. "Network-Forensics". Picks the row colour and the label. */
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

export function shortTitle(file: QuartzPluginData): string {
  return text(file, "short") ?? file.frontmatter?.title ?? ""
}

export function published(file: QuartzPluginData): Date | undefined {
  return file.dates?.published ?? file.dates?.created
}

export function isoDay(date: Date | undefined): string {
  return date ? date.toISOString().slice(0, 10) : ""
}

/** Every page except the home page, folder pages and tag pages, newest first. */
export function recordsIn(allFiles: QuartzPluginData[]): QuartzPluginData[] {
  return allFiles
    .filter((f) => f.slug && !f.slug.endsWith("index") && !f.slug.startsWith("tags/"))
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

export type RoadMap = { columns: string[]; trails: Trail[] }

/**
 * Lays the investigations out as trails: one column per ATT&CK tactic they reach,
 * one fixed point per technique. A technique with several tactics sits at its first one.
 */
export function roadMap(allFiles: QuartzPluginData[]): RoadMap {
  const files = investigationsIn(allFiles)
  const used = new Map<string, Technique>()
  files.forEach((f) => techniquesOf(f).forEach((t) => used.set(t.id, t)))
  const inColumn = tactics
    .map((name, i) => ({
      name,
      techniques: [...used.values()]
        .filter((t) => t.tactics[0] === i)
        .map((t) => t.id)
        .sort(),
    }))
    .filter((c) => c.techniques.length > 0)

  const points = new Map<string, Hit>()
  inColumn.forEach(({ techniques }, c) => {
    const n = techniques.length
    techniques.forEach((id, k) => {
      // points of one column stand side by side and jump up and down, so no trail runs vertically
      const lean = n > 1 ? (k / (n - 1) - 0.5) * 0.66 : 0
      const row = n > 2 ? (k % 2 ? n - Math.ceil(k / 2) : k / 2) : (k + c) % 2
      const v = n > 1 ? 0.08 + (0.84 * row) / (n - 1) : c % 2 ? 0.3 : 0.7
      points.set(id, { id, name: used.get(id)!.name, u: (c + 0.5 + lean) / inColumn.length, v })
    })
  })
  return {
    columns: inColumn.map((c) => c.name),
    trails: files.map((f) => ({
      slug: f.slug!,
      area: areaOf(f.slug!),
      hits: techniquesOf(f)
        .map((t) => points.get(t.id)!)
        .sort((a, b) => a.u - b.u),
    })),
  }
}
