import { QuartzPluginData } from "../plugins/vfile"
import { FullSlug, resolveRelative } from "../util/path"
import {
  areaLabel,
  areaOf,
  isoDay,
  published,
  readableDay,
  shortTitle,
  text,
} from "../util/records"

/** One row per page: title, what came out of it, area and date */
export const RecordRows = ({
  files,
  from,
  showArea = true,
}: {
  files: QuartzPluginData[]
  from: FullSlug
  showArea?: boolean
}) => (
  <ul class="records">
    {files.map((file) => {
      const area = areaOf(file.slug!)
      const date = published(file)
      return (
        <li data-area={area}>
          <a href={resolveRelative(from, file.slug!)}>
            <span class="record-title">{shortTitle(file)}</span>
            <span class="record-result">{text(file, "summary") ?? text(file, "result")}</span>
            <span class="record-about">
              {showArea && (
                <span class="area" data-area={area}>
                  {areaLabel(area)}
                </span>
              )}
              {date && <time datetime={isoDay(date)}>{readableDay(date)}</time>}
            </span>
          </a>
        </li>
      )
    })}
  </ul>
)
