import { QuartzPluginData } from "../plugins/vfile"
import { FullSlug, resolveRelative } from "../util/path"
import {
  PROJECTS,
  areaLabel,
  areaOf,
  isoDay,
  list,
  published,
  shortTitle,
  tactics,
  techniquesOf,
  text,
} from "../util/records"

/** Everything the filter bar looks at for one row */
export function haystack(file: QuartzPluginData): string {
  const techniques = techniquesOf(file)
  return [
    shortTitle(file),
    file.frontmatter?.title,
    text(file, "summary") ?? file.frontmatter?.description,
    text(file, "source"),
    areaLabel(areaOf(file.slug!)),
    isoDay(published(file)),
    ...list(file, "tools"),
    ...techniques.flatMap((t) => [t.id, t.name, ...t.tactics.map((i) => tactics[i])]),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase()
}

/** How many pages the filter shows for a value, with the same rule the filter bar uses */
export function matches(files: QuartzPluginData[], value: string): number {
  const words = value.toLowerCase().split(/\s+/)
  return files.filter((file) => {
    const all = haystack(file)
    return words.every((word) => all.includes(word))
  }).length
}

export const RecordRows = ({ files, from }: { files: QuartzPluginData[]; from: FullSlug }) => (
  <ul class="records">
    {files.map((file) => {
      const area = areaOf(file.slug!)
      return (
        <li class="record" data-area={area} data-search={haystack(file)}>
          <a href={resolveRelative(from, file.slug!)} data-record={file.slug}>
            <time datetime={isoDay(published(file))}>{isoDay(published(file))}</time>
            <span class="record-area">
              {area === PROJECTS ? (list(file, "tools")[0] ?? areaLabel(area)) : areaLabel(area)}
            </span>
            <span class="record-title" lang={text(file, "short") ? undefined : text(file, "lang")}>
              {shortTitle(file)}
            </span>
          </a>
        </li>
      )
    })}
  </ul>
)
