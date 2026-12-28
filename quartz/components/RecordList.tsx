import { QuartzPluginData } from "../plugins/vfile"
import { FullSlug, resolveRelative } from "../util/path"
import { areaLabel, areaOf, isoDay, published, roadMap, shortTitle, text } from "../util/records"
import { TrailMark } from "./Scenery"

/** Rows with title, facts and the little picture of the trail */
export const RecordRows = ({
  files,
  from,
  allFiles,
}: {
  files: QuartzPluginData[]
  from: FullSlug
  allFiles: QuartzPluginData[]
}) => {
  const trails = new Map(roadMap(allFiles).trails.map((t) => [t.slug, t]))
  return (
    <ul class="records">
      {files.map((file) => {
        const area = areaOf(file.slug!)
        const trail = trails.get(file.slug!)
        return (
          <li>
            <a href={resolveRelative(from, file.slug!)}>
              <span class="record-title">{shortTitle(file)}</span>
              <span class="record-about">
                {areaLabel(area)}
                <span>{text(file, "source")}</span>
                <time datetime={isoDay(published(file))}>{isoDay(published(file))}</time>
              </span>
              {trail && trail.hits.length > 0 && <TrailMark area={area} hits={trail.hits} />}
            </a>
          </li>
        )
      })}
    </ul>
  )
}
