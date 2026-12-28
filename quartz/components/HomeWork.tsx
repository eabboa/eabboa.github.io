import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { joinSegments, resolveRelative } from "../util/path"
import {
  PROJECTS,
  WRITE_UPS,
  areaLabel,
  areaOf,
  investigationsIn,
  list,
  projectsIn,
  shortTitle,
  text,
} from "../util/records"

const SHOWN = 4

// Line icons for the projects, picked with `icon` in the frontmatter
const icons: Record<string, string> = {
  person:
    "M15.5 20v-1.5a4 4 0 0 0-4-4h-4a4 4 0 0 0-4 4V20M9.5 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7M16 10.5l2 2 3.5-3.5",
  shield: "M12 21s7.5-3 7.5-9.5V5.5L12 3 4.5 5.5V11.5C4.5 18 12 21 12 21ZM8.8 11.8l2.3 2.3 4.2-4.3",
  mail: "M3.5 5.5h17v13h-17ZM3.5 7l8.5 6.5L20.5 7",
  wifi: "M2.5 9.5a14 14 0 0 1 19 0M6 13.2a9 9 0 0 1 12 0M9.3 16.7a4.2 4.2 0 0 1 5.4 0M12 20h.01",
  code: "M8.5 7 3.5 12l5 5M15.5 7l5 5-5 5",
}

// Under the About text: projects, certificates and the newest write-ups, all on one screen.
// Certificates come from content/index.md as "Name | what it is | from whom and when | link"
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
                  <svg viewBox="0 0 24 24" aria-hidden="true">
                    <path d={icons[text(file, "icon") ?? "code"] ?? icons.code} />
                  </svg>
                  <div>
                    <b>{shortTitle(file)}</b>
                    <span>{text(file, "summary") ?? text(file, "result")}</span>
                  </div>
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
                  <b>{name}</b>
                  <span>{what}</span>
                  <small>{date}</small>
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
              const area = areaOf(file.slug!)
              return (
                <li>
                  <a href={resolveRelative(slug, file.slug!)}>
                    <b>{shortTitle(file)}</b>
                    <span class="area" data-area={area}>
                      {areaLabel(area)}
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
