import { promises as fs } from "fs"
import path from "path"
import { SatoriOptions } from "satori/wasm"
import { ImageOptions } from "./og"
import { PROJECTS, areaLabel, areaOf, techniquesOf } from "./records"
import { QUARTZ } from "./path"
import { Hit, lightOf, seeded, trailPath } from "./trails"

/** Fonts for the share images, read from the repo so the build needs no download */
export async function shareCardFonts(): Promise<SatoriOptions["fonts"]> {
  const read = (name: string) => fs.readFile(path.join(QUARTZ, "util", "fonts", name))
  return [
    { name: "Display", data: await read("MonaSans-Display.ttf"), weight: 700, style: "normal" },
    { name: "Text", data: await read("MonaSans-Text.ttf"), weight: 400, style: "normal" },
  ]
}

/** A light trail across the card, with one point per technique */
function trailImage(area: string, seed: string, count: number): string {
  const random = seeded(seed)
  const n = Math.max(3, Math.min(7, count))
  const hits: Hit[] = Array.from({ length: n }, (_, i) => ({
    id: "",
    name: "",
    u: 0.1 + (0.8 * i) / (n - 1),
    v: (i % 2 ? 0.72 : 0.18) + random() * 0.14,
  }))
  const d = trailPath(hits, 1200, 190, 0.6, 0.4)
  const c = `rgb(${lightOf(area).join(",")})`
  const line = (width: number, opacity: number, colour = c) =>
    `<path d="${d}" fill="none" stroke="${colour}" stroke-width="${width}" stroke-opacity="${opacity}" stroke-linecap="round"/>`
  const halo = [44, 32, 22, 14, 9].map((w) => line(w, 0.07)).join("")
  const points = hits
    .map((h) => {
      const at = `cx="${h.u * 1200}" cy="${h.v * 190}"`
      return `<circle ${at} r="8" fill="${c}"/><circle ${at} r="3.5" fill="#fff"/>`
    })
    .join("")
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="250" viewBox="0 -30 1200 250">${halo}${line(4, 1)}${line(1.6, 0.9, "#fff")}${points}</svg>`
  return `data:image/svg+xml;base64,${Buffer.from(svg).toString("base64")}`
}

/** The picture LinkedIn and chat apps show when a page is shared */
export const shareCard = ({ title, fileData }: ImageOptions) => {
  const slug = fileData.slug ?? ""
  const area = areaOf(slug)
  const label = slug.endsWith("index") || fileData.frontmatter?.lang === "tr" ? "" : areaLabel(area)
  const size = title.length > 56 ? 62 : title.length > 32 ? 74 : 100
  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        width: "100%",
        height: "100%",
        background: "linear-gradient(#050c17, #0a2033 60%, #143a4c)",
        color: "#eef4f8",
        fontFamily: "Text",
        position: "relative",
      }}
    >
      <img
        src={trailImage(area === PROJECTS ? "" : area, slug, techniquesOf(fileData).length)}
        width={1200}
        height={250}
        style={{ position: "absolute", left: 0, top: 306 }}
      />
      <div style={{ display: "flex", padding: "52px 64px 0", fontSize: 30, color: "#a9bac9" }}>
        {label || " "}
      </div>
      <div
        style={{
          display: "flex",
          padding: "16px 64px 0",
          fontFamily: "Display",
          fontSize: size,
          lineHeight: 1.08,
          letterSpacing: "-0.03em",
        }}
      >
        {title}
      </div>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          position: "absolute",
          left: 64,
          right: 64,
          bottom: 40,
          fontSize: 30,
        }}
      >
        <span>Enes Arda Baydaş</span>
        <span>enesardabaydas.dev</span>
      </div>
    </div>
  )
}
