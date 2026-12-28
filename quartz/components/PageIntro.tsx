import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import readingTime from "reading-time"
import { FullSlug, resolveRelative } from "../util/path"
import { areaOf, isoDay, list, published, techniquesOf, text } from "../util/records"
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

// Coloured header of every page except the home page: title, short description and the facts
export default (() => {
  const PageIntro: QuartzComponent = ({ fileData, allFiles }: QuartzComponentProps) => {
    const slug = fileData.slug! as FullSlug
    const title = fileData.frontmatter?.title
    if (slug.endsWith("index") || slug.startsWith("tags/")) {
      return <h1>{title}</h1>
    }

    const turkish = fileData.frontmatter?.lang === "tr"
    const t = turkish ? words.tr : words.en
    const area = areaOf(slug)
    const folder = allFiles.find((f) => f.slug === `${area}/index`)
    const techniques = techniquesOf(fileData)
    const tools = turkish ? [] : list(fileData, "tools")
    const source = turkish ? undefined : text(fileData, "source")
    const repo = text(fileData, "repo")
    const first = isoDay(published(fileData))
    const last = isoDay(fileData.dates?.modified)

    return (
      <>
        {folder && (
          <p class="intro-area">
            <a href={resolveRelative(slug, folder.slug!)}>{folder.frontmatter?.title}</a>
          </p>
        )}
        <h1>{title}</h1>
        <p class="intro-text">{fileData.frontmatter?.description}</p>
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
          {techniques.length > 0 && (
            <div class="facts-wide">
              <dt>ATT&CK</dt>
              <dd>
                <ul>
                  {techniques.map((technique) => (
                    <li>
                      <a href={`/?filter=${technique.id}#work`}>{technique.name}</a>{" "}
                      <span class="technique-id">{technique.id}</span>
                    </li>
                  ))}
                </ul>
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
