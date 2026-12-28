import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { RecordRows } from "./RecordList"
import { WRITE_UPS, areaOf, recordsIn } from "../util/records"

// Links each write-up to up to 4 others: same folder first, then the newest ones
export default (() => {
  const RelatedPosts: QuartzComponent = ({ allFiles, fileData }: QuartzComponentProps) => {
    const slug = fileData.slug!
    if (slug === WRITE_UPS || slug.endsWith("index") || slug.startsWith("tags/")) return null
    if (fileData.frontmatter?.lang === "tr") return null

    const same = (s: string) => (areaOf(s) === areaOf(slug) ? 1 : 0)
    const related = recordsIn(allFiles)
      .filter((f) => f.slug !== slug && f.frontmatter?.lang !== "tr")
      .sort((a, b) => same(b.slug!) - same(a.slug!))
      .slice(0, 4)
    if (related.length === 0) return null

    return (
      <nav class="related-posts" aria-label="Related write-ups">
        <h2>Read next</h2>
        <RecordRows files={related} from={slug} />
      </nav>
    )
  }
  return RelatedPosts
}) satisfies QuartzComponentConstructor
