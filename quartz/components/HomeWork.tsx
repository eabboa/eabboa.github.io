import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { joinSegments, resolveRelative } from "../util/path"
import {
  PROJECTS,
  WRITE_UPS,
  areaLabel,
  areaOf,
  investigationsIn,
  isoDay,
  list,
  projectsIn,
  published,
  readableDay,
  shortTitle,
  text,
} from "../util/records"

const SHOWN = 6

// Under the About text: projects, certificates and the newest write-ups, all on one screen.
// Certificates come from content/index.md as "Name | what it is | month and year | link"
export default (() => {
  const HomeWork: QuartzComponent = ({ allFiles, fileData }: QuartzComponentProps) => {
    const slug = fileData.slug!
    const writeUps = investigationsIn(allFiles)
    return (
      <div class="overview">
        <section class="projects" aria-labelledby="projects">
          <h2 id="projects">
            <a href={joinSegments(".", `${PROJECTS}/`)}>Projects</a>
          </h2>
          <ul>
            {projectsIn(allFiles).map((file) => (
              <li>
                <a href={resolveRelative(slug, file.slug!)}>
                  <b>{shortTitle(file)}</b>
                  <span>{text(file, "summary") ?? text(file, "result")}</span>
                </a>
              </li>
            ))}
          </ul>
        </section>

        <section class="certificates" aria-labelledby="certificates">
          <h2 id="certificates">Certificates</h2>
          <ul>
            {list(fileData, "credentials").map((line) => {
              const [name, what, date, link] = line.split("|").map((part) => part.trim())
              const inside = (
                <>
                  <b>
                    {name} <i>{date}</i>
                  </b>
                  <span>{what}</span>
                </>
              )
              return (
                <li>
                  {link ? (
                    <a href={link} title={`Verify ${name}`}>
                      {inside}
                    </a>
                  ) : (
                    <div>{inside}</div>
                  )}
                </li>
              )
            })}
          </ul>
        </section>

        <section class="newest" aria-labelledby="write-ups">
          <h2 id="write-ups">
            <a href={joinSegments(".", WRITE_UPS)}>Write-ups</a>
          </h2>
          <ul>
            {writeUps.slice(0, SHOWN).map((file) => {
              const date = published(file)
              return (
                <li>
                  <a href={resolveRelative(slug, file.slug!)}>
                    <b>{shortTitle(file)}</b>
                    <span>
                      {areaLabel(areaOf(file.slug!))},{" "}
                      <time datetime={isoDay(date)}>{readableDay(date)}</time>
                    </span>
                  </a>
                </li>
              )
            })}
          </ul>
          <p>
            <a href={joinSegments(".", WRITE_UPS)}>All {writeUps.length} write-ups</a>
          </p>
        </section>
      </div>
    )
  }
  return HomeWork
}) satisfies QuartzComponentConstructor
