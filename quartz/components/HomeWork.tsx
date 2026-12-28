import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { resolveRelative } from "../util/path"
import {
  areaLabel,
  areaOf,
  attackVersion,
  investigationsIn,
  list,
  projectsIn,
  roadMap,
  shortTitle,
  text,
} from "../util/records"
import { lightOf } from "../util/trails"
import { ProjectArt } from "./ProjectArt"

const inWords = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten",
  "Eleven", "Twelve", "Thirteen", "Fourteen", "Fifteen", "Sixteen", "Seventeen", "Eighteen"] // prettier-ignore

// The road of the hero turns into a map here: one trail per investigation, one column per tactic
export default (() => {
  const HomeWork: QuartzComponent = ({ allFiles, fileData }: QuartzComponentProps) => {
    const slug = fileData.slug!
    const map = roadMap(allFiles)
    const investigations = investigationsIn(allFiles)
    const count = investigations.length
    return (
      <>
        <section class="traces" id="investigations">
          <div class="traces-head">
            <h2>{inWords[count] ?? count} investigations, one trail each</h2>
            <p>
              Each trail follows one attack through the MITRE ATT&CK tactics, from the way in to the
              damage. Open one to see how I found it.
            </p>
          </div>
          <div class="traces-body">
            <ol class="trace-list">
              {investigations.map((file) => (
                <li
                  data-trail={file.slug}
                  style={{ "--light-trail": `rgb(${lightOf(areaOf(file.slug!)).join(" ")})` }}
                >
                  <a href={resolveRelative(slug, file.slug!)}>
                    <span class="trace-title">{shortTitle(file)}</span>
                    <span class="trace-about">
                      {areaLabel(areaOf(file.slug!))}
                      {text(file, "source") && <span>{text(file, "source")}</span>}
                    </span>
                  </a>
                </li>
              ))}
            </ol>
            <div class="trace-map" aria-hidden="true">
              <div class="trace-frame" data-road="map"></div>
              <ol class="trace-columns">
                {map.columns.map((name) => (
                  <li>{name}</li>
                ))}
              </ol>
              <script
                type="application/json"
                id="road-data"
                dangerouslySetInnerHTML={{
                  __html: JSON.stringify(map.trails).replaceAll("<", "\\u003c"),
                }}
              ></script>
            </div>
          </div>
          <p class="attack-notice">
            Technique names follow ATT&CK v{attackVersion}. ATT&CK is a registered trademark of The
            MITRE Corporation.
          </p>
        </section>

        <section class="projects" id="projects">
          <h2>Things I built</h2>
          <div class="project-grid">
            {projectsIn(allFiles).map((file) => {
              const repo = text(file, "repo")
              return (
                <article class="project">
                  <ProjectArt file={file} />
                  <div class="project-words">
                    <h3>
                      <a href={resolveRelative(slug, file.slug!)}>{shortTitle(file)}</a>
                    </h3>
                    <p>{text(file, "summary") ?? file.frontmatter?.description}</p>
                    <p class="project-foot">
                      <span>{list(file, "tools").join(", ")}</span>
                      {repo && <a href={repo}>Code on GitHub</a>}
                    </p>
                  </div>
                </article>
              )
            })}
          </div>
        </section>
      </>
    )
  }
  return HomeWork
}) satisfies QuartzComponentConstructor
