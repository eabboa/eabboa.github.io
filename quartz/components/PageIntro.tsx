import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { unescapeHTML } from "../util/escape"
import readingTime from "reading-time"
import { FullSlug, resolveRelative } from "../util/path"
import { areaOf, isoDay, list, published, roadMap, text } from "../util/records"
import { lightOf } from "../util/trails"
import { Hills, TrailBand } from "./Scenery"
import { ProjectArt } from "./ProjectArt"
// @ts-ignore
import script from "./scripts/zoom.inline"

const words = {
  en: {
    published: "Published",
    updated: "Updated",
    length: "Length",
    minutes: (n: number) => `${n} min read`,
    source: "Source",
    tools: "Tools",
    code: "Code",
    onGitHub: "View on GitHub",
  },
  tr: {
    published: "Yayın tarihi",
    updated: "Güncelleme",
    length: "Okuma süresi",
    minutes: (n: number) => `${n} dakika`,
    source: "Kaynak",
    tools: "Araçlar",
    code: "Kod",
    onGitHub: "GitHub'da görüntüle",
  },
}

// Header of every page except the home page: a night sky with the title,
// and under it the trail of the investigation or the picture of the project
export default (() => {
  const PageIntro: QuartzComponent = ({ fileData, allFiles }: QuartzComponentProps) => {
    const slug = fileData.slug! as FullSlug
    const title = fileData.frontmatter?.title
    const area = areaOf(slug)
    const sky = { "--light-trail": `rgb(${lightOf(area).join(" ")})` }
    if (slug.endsWith("index") || slug.startsWith("tags/")) {
      return (
        <div class="intro intro-list" style={sky}>
          <Hills seed={slug} />
          <div class="intro-words">
            <h1>{title}</h1>
            <p class="intro-text">{unescapeHTML(fileData.text ?? "")}</p>
          </div>
        </div>
      )
    }

    const turkish = fileData.frontmatter?.lang === "tr"
    const t = turkish ? words.tr : words.en
    const folder = allFiles.find((f) => f.slug === `${area}/index`)
    const trail = roadMap(allFiles).trails.find((x) => x.slug === slug)
    const tools = turkish ? [] : list(fileData, "tools")
    const source = turkish ? undefined : text(fileData, "source")
    const repo = text(fileData, "repo")
    const first = isoDay(published(fileData))
    const last = isoDay(fileData.dates?.modified)

    return (
      <>
        <div class="intro" style={sky}>
          <div class="intro-words">
            {folder && (
              <p class="intro-area">
                <a href={resolveRelative(slug, folder.slug!)}>{folder.frontmatter?.title}</a>
              </p>
            )}
            <h1>{title}</h1>
            <p class="intro-text">{fileData.frontmatter?.description}</p>
          </div>
          {trail ? (
            <TrailBand area={area} hits={trail.hits} />
          ) : (
            <div class="art-band">
              <ProjectArt file={fileData} />
            </div>
          )}
        </div>
        <dl class="facts">
          <div>
            <dt>{t.published}</dt>
            <dd>
              <time datetime={first}>{first}</time>
            </dd>
          </div>
          {last > first && (
            <div>
              <dt>{t.updated}</dt>
              <dd>
                <time datetime={last}>{last}</time>
              </dd>
            </div>
          )}
          <div>
            <dt>{t.length}</dt>
            <dd>{t.minutes(Math.ceil(readingTime(fileData.text ?? "").minutes))}</dd>
          </div>
          {source && (
            <div>
              <dt>{t.source}</dt>
              <dd>{source}</dd>
            </div>
          )}
          {tools.length > 0 && (
            <div>
              <dt>{t.tools}</dt>
              <dd>{tools.join(", ")}</dd>
            </div>
          )}
          {repo && (
            <div>
              <dt>{t.code}</dt>
              <dd>
                <a href={repo}>{t.onGitHub}</a>
              </dd>
            </div>
          )}
        </dl>
      </>
    )
  }

  PageIntro.afterDOMLoaded = script
  return PageIntro
}) satisfies QuartzComponentConstructor
