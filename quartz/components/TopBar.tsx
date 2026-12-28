import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { FullSlug, joinSegments, pathToRoot } from "../util/path"
import { PROJECTS, WRITE_UPS, areaOf } from "../util/records"
import SearchConstructor from "./Search"

// Tabs in the corner of the panel
export default (() => {
  const Search = SearchConstructor()

  const TopBar: QuartzComponent = (props: QuartzComponentProps) => {
    const slug = props.fileData.slug! as FullSlug
    const home = slug === "404" ? "/" : pathToRoot(slug)
    const isInside = slug !== "index" && slug !== "404" && !slug.startsWith("tags/")
    const inProjects = isInside && areaOf(slug) === PROJECTS
    const tab = (on: boolean, own: string) =>
      !on ? undefined : slug === own ? ("page" as const) : ("true" as const)
    return (
      <div class="tabs" lang="en">
        <nav aria-label="Main">
          <a href={home} aria-current={tab(slug === "index", "index")}>
            Home
          </a>
          <a
            href={joinSegments(home, `${PROJECTS}/`)}
            aria-current={tab(inProjects, `${PROJECTS}/index`)}
          >
            Projects
          </a>
          <a
            href={joinSegments(home, WRITE_UPS)}
            aria-current={tab(isInside && !inProjects, WRITE_UPS)}
          >
            Write-ups
          </a>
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
