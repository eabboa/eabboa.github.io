import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { FullSlug, joinSegments, pathToRoot } from "../util/path"
import { PROJECTS, areaOf } from "../util/records"
import SearchConstructor from "./Search"

// Tabs in the corner of the panel
export default (() => {
  const Search = SearchConstructor()

  const TopBar: QuartzComponent = (props: QuartzComponentProps) => {
    const slug = props.fileData.slug! as FullSlug
    const home = slug === "404" ? "/" : pathToRoot(slug)
    const isInside = slug !== "index" && slug !== "404" && !slug.startsWith("tags/")
    const inProjects = isInside && areaOf(slug) === PROJECTS
    const current = (on: boolean) => (on ? "true" : undefined)
    return (
      <div class="tabs" lang="en">
        <nav aria-label="Main">
          <a href={joinSegments(home, "#projects")} aria-current={current(inProjects)}>
            Projects
          </a>
          <a href={joinSegments(home, "#certificates")}>Certificates</a>
          <a
            href={joinSegments(home, "#write-ups")}
            aria-current={current(isInside && !inProjects)}
          >
            Write-ups
          </a>
          <a href={joinSegments(home, "#about")}>About</a>
        </nav>
        <Search {...props} />
      </div>
    )
  }

  TopBar.css = Search.css
  TopBar.beforeDOMLoaded = Search.beforeDOMLoaded
  TopBar.afterDOMLoaded = Search.afterDOMLoaded
  return TopBar
}) satisfies QuartzComponentConstructor
