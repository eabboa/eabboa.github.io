import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { resolveRelative } from "../util/path"

// Links each write-up to up to 4 others: same folder first, then the newest ones
export default (() => {
  const RelatedPosts: QuartzComponent = ({ allFiles, fileData }: QuartzComponentProps) => {
    const slug = fileData.slug!
    if (slug.endsWith("index") || fileData.frontmatter?.lang === "tr") return null

    const folder = slug.split("/")[0]
    const time = (f: (typeof allFiles)[number]) => f.dates?.published?.getTime() ?? 0
    const sameFolder = (f: (typeof allFiles)[number]) => (f.slug!.startsWith(folder + "/") ? 1 : 0)
    const related = allFiles
      .filter((f) => f.slug !== slug && !f.slug!.endsWith("index") && f.frontmatter?.lang !== "tr")
      .sort((a, b) => sameFolder(b) - sameFolder(a) || time(b) - time(a))
      .slice(0, 4)
    if (related.length === 0) return null

    return (
      <nav class="related-posts" aria-label="Related write-ups">
        <h2>Read next</h2>
        <ul>
          {related.map((f) => (
            <li>
              <a href={resolveRelative(slug, f.slug!)} class="internal">
                {f.frontmatter?.title}
              </a>
            </li>
          ))}
        </ul>
      </nav>
    )
  }
  return RelatedPosts
}) satisfies QuartzComponentConstructor
