import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { areaLabel, areaOf, investigationsIn } from "../util/records"
import { RecordRows } from "./RecordList"

// Every write-up, with buttons that show one area. Works without a script.
export default (() => {
  const WriteUps: QuartzComponent = ({ allFiles, fileData }: QuartzComponentProps) => {
    const writeUps = investigationsIn(allFiles)
    const areas = [...new Set(writeUps.map((f) => areaOf(f.slug!)))].sort()
    const hidden = areas.map(
      (area) => `.write-ups:has([value="${area}"]:checked) .records li:not([data-area="${area}"])`,
    )
    return (
      <section class="write-ups">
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
        <style dangerouslySetInnerHTML={{ __html: `${hidden.join(",")}{display:none}` }} />
        <RecordRows files={writeUps} from={fileData.slug!} />
      </section>
    )
  }
  return WriteUps
}) satisfies QuartzComponentConstructor
