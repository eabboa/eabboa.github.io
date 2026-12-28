import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { areaLabel, areaOf, investigationsIn, list, projectsIn } from "../util/records"
import { ProjectCards } from "./ProjectCards"
import { RecordRows } from "./RecordList"

// Projects, certificates and write-ups, in this order.
// Certificates come from content/index.md as "Name | what it is | month and year | link"
export default (() => {
  const HomeWork: QuartzComponent = ({ allFiles, fileData }: QuartzComponentProps) => {
    const slug = fileData.slug!
    const writeUps = investigationsIn(allFiles)
    const areas = [...new Set(writeUps.map((f) => areaOf(f.slug!)))].sort()
    return (
      <>
        <section id="projects">
          <h2>Projects</h2>
          <ProjectCards files={projectsIn(allFiles)} from={slug} />
        </section>

        <section id="certificates">
          <h2>Certificates</h2>
          <ul class="certificates">
            {list(fileData, "credentials").map((line) => {
              const [name, what, date, link] = line.split("|").map((part) => part.trim())
              const inside = (
                <>
                  <b>
                    {name.split(" ").map((word, i) => (
                      <>
                        {i > 0 && " "}
                        <span>{word}</span>
                      </>
                    ))}
                  </b>
                  <span>{what}</span>
                  <span class="when">{link ? `${date}, verify` : date}</span>
                </>
              )
              return <li>{link ? <a href={link}>{inside}</a> : <div>{inside}</div>}</li>
            })}
          </ul>
        </section>

        <section id="write-ups" class="write-ups">
          <h2>Write-ups</h2>
          <fieldset class="filter">
            <legend>Show</legend>
            <label>
              <input type="radio" name="area" value="all" checked />
              All {writeUps.length}
            </label>
            {areas.map((area) => (
              <label>
                <input type="radio" name="area" value={area} />
                {areaLabel(area)}
              </label>
            ))}
          </fieldset>
          <style
            dangerouslySetInnerHTML={{
              __html: areas
                .map(
                  (area) =>
                    `.write-ups:has([value="${area}"]:checked) .records li:not([data-area="${area}"])`,
                )
                .join(",")
                .concat("{display:none}"),
            }}
          />
          <RecordRows files={writeUps} from={slug} />
        </section>
      </>
    )
  }
  return HomeWork
}) satisfies QuartzComponentConstructor
