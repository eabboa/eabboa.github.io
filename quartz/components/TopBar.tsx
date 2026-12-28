import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { concatenateResources } from "../util/resources"
import { FullSlug, joinSegments, pathToRoot } from "../util/path"
import SearchConstructor from "./Search"
import DarkmodeConstructor from "./Darkmode"

export default (() => {
  const Search = SearchConstructor()
  const Darkmode = DarkmodeConstructor()

  const TopBar: QuartzComponent = (props: QuartzComponentProps) => {
    const { cfg, fileData } = props
    const slug = fileData.slug! as FullSlug
    const root = slug === "404" ? "" : pathToRoot(slug)
    const home = slug === "404" ? "/" : root
    return (
      <header class="topbar">
        <a class="brand" href={home} aria-current={slug === "index" ? "page" : undefined}>
          {cfg.pageTitle}
        </a>
        <nav aria-label="Main">
          <a href={joinSegments(home, "Engineering-Projects/")}>Projects</a>
          <a href={joinSegments(home, "#work")}>Investigations</a>
          <a href={joinSegments(home, "#about")}>About</a>
          <a href="#contact">Contact</a>
        </nav>
        <Search {...props} />
        <Darkmode {...props} />
      </header>
    )
  }

  TopBar.css = concatenateResources(Search.css, Darkmode.css)
  TopBar.beforeDOMLoaded = concatenateResources(Search.beforeDOMLoaded, Darkmode.beforeDOMLoaded)
  TopBar.afterDOMLoaded = concatenateResources(Search.afterDOMLoaded, Darkmode.afterDOMLoaded)
  return TopBar
}) satisfies QuartzComponentConstructor
