import { promises as fs } from "fs"
import path from "path"
import { SatoriOptions } from "satori/wasm"
import { ImageOptions } from "./og"
import { areaLabel, areaOf } from "./records"
import { QUARTZ } from "./path"

// Same row colours as quartz/styles/custom.scss
const tints: Record<string, string> = {
  "Network-Forensics": "#daeeff",
  "SIEM-Hunting": "#e4ffc7",
  "Detection-Engineering": "#e7e6ff",
  "Incident-Response": "#faf0d7",
  "Malware-Analysis": "#fce0ff",
}
const ink = "#14213d"

/** Fonts for the share images, read from the repo so the build needs no download */
export async function shareCardFonts(): Promise<SatoriOptions["fonts"]> {
  const read = (name: string) => fs.readFile(path.join(QUARTZ, "util", "fonts", name))
  return [
    { name: "Display", data: await read("MonaSans-Display.ttf"), weight: 700, style: "normal" },
    { name: "Text", data: await read("MonaSans-Text.ttf"), weight: 400, style: "normal" },
  ]
}

/** The picture LinkedIn and chat apps show when a page is shared */
export const shareCard = ({ title, fileData }: ImageOptions) => {
  const slug = fileData.slug ?? ""
  const area = areaOf(slug)
  const label = slug.endsWith("index") || fileData.frontmatter?.lang === "tr" ? "" : areaLabel(area)
  const size = title.length > 60 ? 64 : title.length > 36 ? 76 : 96
  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        width: "100%",
        height: "100%",
        padding: "64px 72px",
        background: tints[area] ?? "#eaeef5",
        color: ink,
        fontFamily: "Text",
      }}
    >
      <div style={{ display: "flex", fontSize: 34 }}>{label}</div>
      <div style={{ display: "flex", fontFamily: "Display", fontSize: size, lineHeight: 1.12 }}>
        {title}
      </div>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 34 }}>
        <span>Enes Arda Baydaş</span>
        <span>enesardabaydas.dev</span>
      </div>
    </div>
  )
}
