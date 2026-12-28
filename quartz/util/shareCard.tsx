import { promises as fs } from "fs"
import path from "path"
import { SatoriOptions } from "satori/wasm"
import { ImageOptions } from "./og"
import { areaLabel, areaOf, shortTitle, text } from "./records"
import { QUARTZ } from "./path"

/** Fonts for the share images, read from the repo so the build needs no download */
export async function shareCardFonts(): Promise<SatoriOptions["fonts"]> {
  const read = (name: string) => fs.readFile(path.join(QUARTZ, "util", "fonts", name))
  return [
    { name: "Display", data: await read("DMSans-Display.ttf"), weight: 700, style: "normal" },
    { name: "Text", data: await read("DMSans-Text.ttf"), weight: 400, style: "normal" },
  ]
}

/** The picture LinkedIn and chat apps show when a page is shared: title and result */
export const shareCard = ({ title, fileData }: ImageOptions) => {
  const slug = fileData.slug ?? ""
  const turkish = fileData.frontmatter?.lang === "tr"
  const isList = slug.endsWith("index")
  const label = isList || turkish ? "" : areaLabel(areaOf(slug))
  const heading = isList || turkish ? title : shortTitle(fileData)
  const result = text(fileData, "result") ?? ""
  return (
    <div
      style={{
        display: "flex",
        width: "100%",
        height: "100%",
        padding: 36,
        background: "#000000",
        color: "#f1efea",
        fontFamily: "Text",
      }}
    >
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          width: "100%",
          padding: "44px 52px",
          background: "#131315",
          border: "2px solid #2a2a2e",
          borderRadius: 30,
        }}
      >
        <div style={{ display: "flex", fontSize: 30, color: "#a19f9a" }}>{label || " "}</div>
        <div
          style={{
            display: "flex",
            marginTop: 14,
            fontFamily: "Display",
            fontSize: heading.length > 44 ? 60 : 70,
            lineHeight: 1.14,
            letterSpacing: "-0.015em",
          }}
        >
          {heading}
        </div>
        <div
          style={{
            display: "flex",
            marginTop: 24,
            fontSize: 34,
            lineHeight: 1.35,
            color: "#f0b64a",
          }}
        >
          {result || " "}
        </div>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            marginTop: "auto",
            fontSize: 30,
            color: "#cfcdc8",
          }}
        >
          <span>Enes Arda Baydaş</span>
          <span>enesardabaydas.dev</span>
        </div>
      </div>
    </div>
  )
}
