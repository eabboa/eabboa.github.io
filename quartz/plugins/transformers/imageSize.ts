import { Root } from "hast"
import { visit } from "unist-util-visit"
import sharp from "sharp"
import path from "path"
import { QuartzTransformerPlugin } from "../types"

/** Writes the real width and height on local images, so the text does not jump while they load */
export const ImageSize: QuartzTransformerPlugin = () => ({
  name: "ImageSize",
  htmlPlugins(ctx) {
    return [
      () => async (tree: Root) => {
        const images: { file: string; properties: Record<string, unknown> }[] = []
        visit(tree, "element", (node) => {
          const src = node.properties?.src
          if (node.tagName !== "img" || typeof src !== "string" || /^https?:/.test(src)) return
          const at = src.indexOf("attachments/")
          if (at < 0) return
          const file = path.join(ctx.argv.directory, decodeURI(src.slice(at)))
          images.push({ file, properties: node.properties })
        })
        for (const { file, properties } of images) {
          try {
            const { width, height } = await sharp(file).metadata()
            Object.assign(properties, { width, height, loading: "lazy", decoding: "async" })
          } catch {
            // a missing file keeps the plain tag
          }
        }
      },
    ]
  },
})
