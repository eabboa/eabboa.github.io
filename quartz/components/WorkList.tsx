import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { QuartzPluginData } from "../plugins/vfile"
import { resolveRelative } from "../util/path"
import { RecordRows, matches } from "./RecordList"
import {
  PROJECTS,
  areaOf,
  assetUrl,
  attackVersion,
  investigationsIn,
  list,
  projectsIn,
  shortTitle,
  tactics,
  techniquesOf,
  text,
} from "../util/records"
// @ts-ignore
import script from "./scripts/worklist.inline"

const FilterLink = ({ value, children }: { value: string; children: any }) => (
  <a href={`?filter=${encodeURIComponent(value)}#work`} data-filter={value}>
    {children}
  </a>
)

// The home page list: projects and investigations as rows, a filter bar on top,
// a preview beside it, and the techniques and tools underneath that drive the filter
export default (() => {
  const WorkList: QuartzComponent = ({ allFiles, fileData }: QuartzComponentProps) => {
    const slug = fileData.slug!
    const projects = projectsIn(allFiles)
    const investigations = investigationsIn(allFiles)
    const all = [...projects, ...investigations]

    const Preview = ({ file, first }: { file: QuartzPluginData; first: boolean }) => {
      const href = resolveRelative(slug, file.slug!)
      const repo = text(file, "repo")
      const shot = text(file, "screenshot")
      const techniques = techniquesOf(file)
      const tools = list(file, "tools")
      const isProject = areaOf(file.slug!) === PROJECTS
      return (
        <div
          class="preview"
          data-area={areaOf(file.slug!)}
          data-preview={file.slug}
          hidden={!first}
        >
          <h3>
            <a href={href}>{shortTitle(file)}</a>
          </h3>
          <p>{text(file, "summary") ?? file.frontmatter?.description}</p>
          {shot && (
            <a href={href} class="preview-shot" tabindex={-1} aria-hidden="true">
              <img src={assetUrl(slug, shot)} alt="" loading="lazy" decoding="async" />
            </a>
          )}
          <dl>
            {text(file, "source") && (
              <div>
                <dt>Source</dt>
                <dd>{text(file, "source")}</dd>
              </div>
            )}
            {tools.length > 0 && (
              <div>
                <dt>Tools</dt>
                <dd>{tools.join(", ")}</dd>
              </div>
            )}
            {techniques.length > 0 && (
              <div>
                <dt>ATT&CK</dt>
                <dd>{techniques.map((t) => t.name).join(", ")}</dd>
              </div>
            )}
          </dl>
          <p class="preview-links">
            <a class="button" href={href}>
              {isProject ? "Read about the project" : "Read the investigation"}
            </a>
            {repo && <a href={repo}>Code on GitHub</a>}
          </p>
        </div>
      )
    }

    const tools = [...new Set(all.flatMap((file) => list(file, "tools")))]
      .map((name) => ({ name, count: matches(all, name) }))
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))

    const techniques = new Map(
      investigations.flatMap((file) => techniquesOf(file)).map((t) => [t.id, t]),
    )
    const byTactic = tactics.map((name, i) => ({
      name,
      techniques: [...techniques.values()]
        .filter((t) => t.tactics.includes(i))
        .map((t) => ({ ...t, count: matches(all, t.id) }))
        .sort((a, b) => b.count - a.count || a.id.localeCompare(b.id)),
    }))

    return (
      <>
        <section class="work" id="work" aria-labelledby="work-title">
          <h2 id="work-title">Projects and investigations</h2>
          <div class="workbench">
            <div class="work-list">
              <form class="filter" role="search">
                <input
                  type="text"
                  name="filter"
                  aria-label="Filter the list"
                  placeholder="Filter by tool, technique or topic"
                  autocomplete="off"
                  autocapitalize="off"
                  spellcheck={false}
                />
                <button type="button" class="filter-clear" hidden>
                  Clear
                </button>
                <output class="filter-count">
                  {all.length} of {all.length}
                </output>
              </form>
              <div class="record-scroll">
                <section>
                  <h3>Projects</h3>
                  <RecordRows files={projects} from={slug} />
                </section>
                <section>
                  <h3>Investigations</h3>
                  <RecordRows files={investigations} from={slug} />
                </section>
                <p class="filter-empty" hidden>
                  Nothing matches this filter. Try a tool such as Wireshark, or a technique ID such
                  as T1197.
                </p>
              </div>
            </div>
            <div class="previews">
              {all.map((file, i) => (
                <Preview file={file} first={i === 0} />
              ))}
            </div>
          </div>
        </section>

        <section class="coverage" id="coverage" aria-labelledby="coverage-title">
          <h2 id="coverage-title">Techniques and tools</h2>
          <p>
            The investigations cover {techniques.size} MITRE ATT&CK techniques. Pick a technique or
            a tool to see the work it appears in.
          </p>
          <div class="tactics">
            {byTactic.map(
              (tactic) =>
                tactic.techniques.length > 0 && (
                  <div class="tactic">
                    <h3>{tactic.name}</h3>
                    <ul>
                      {tactic.techniques.map(({ id, name, count }) => (
                        <li>
                          <FilterLink value={id}>{name}</FilterLink>
                          {count > 1 && <span class="uses"> {count}</span>}
                        </li>
                      ))}
                    </ul>
                  </div>
                ),
            )}
          </div>
          <div class="tools">
            <h3>Tools</h3>
            <ul>
              {tools.map(({ name, count }) => (
                <li>
                  <FilterLink value={name}>{name}</FilterLink>
                  {count > 1 && <span class="uses"> {count}</span>}
                </li>
              ))}
            </ul>
          </div>
          <p class="attack-notice">
            A number shows how many pages match. Technique names follow ATT&CK v{attackVersion}.
            ATT&CK is a registered trademark of The MITRE Corporation.
          </p>
        </section>
      </>
    )
  }

  WorkList.afterDOMLoaded = script
  return WorkList
}) satisfies QuartzComponentConstructor
