import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { unescapeHTML } from "../util/escape"
import readingTime from "reading-time"
import { FullSlug, resolveRelative } from "../util/path"
import {
  WRITE_UPS,
  areaOf,
  isoDay,
  list,
  pairs,
  published,
  readableDay,
  techniquesOf,
  text,
} from "../util/records"
// @ts-ignore
import script from "./scripts/zoom.inline"

const words = {
  en: {
    locale: "en-GB",
    short: "In short",
    result: "Result",
    updated: "updated",
    minutes: (n: number) => `${n} min read`,
    tools: "Tools",
    techniques: "ATT&CK",
    source: "Source",
    code: "Code on GitHub",
  },
  tr: {
    locale: "tr-TR",
    short: "Kısaca",
    result: "Sonuç",
    updated: "güncelleme",
    minutes: (n: number) => `${n} dakikada okunur`,
    tools: "Araçlar",
    techniques: "ATT&CK",
    source: "Kaynak",
    code: "Kod GitHub'da",
  },
}

// Top of every page except the home page: title, then a box that answers
// what happened, how it was found and what came out of it
export default (() => {
  const PageIntro: QuartzComponent = ({ fileData, allFiles }: QuartzComponentProps) => {
    const slug = fileData.slug! as FullSlug
    const title = fileData.frontmatter?.title
    if (slug === WRITE_UPS || slug.endsWith("index") || slug.startsWith("tags/")) {
      return (
        <div class="intro">
          <h1>{title}</h1>
          {slug !== WRITE_UPS && <p class="intro-text">{unescapeHTML(fileData.text ?? "")}</p>}
        </div>
      )
    }

    const turkish = fileData.frontmatter?.lang === "tr"
    const t = turkish ? words.tr : words.en
    const folder = allFiles.find((f) => f.slug === `${areaOf(slug)}/index`)
    const answer = pairs(fileData, "answer")
    const result = text(fileData, "result")
    const techniques = list(fileData, "attack").length > 0 ? techniquesOf(fileData) : []
    const tools = turkish ? [] : list(fileData, "tools")
    const source = turkish ? undefined : text(fileData, "source")
    const repo = text(fileData, "repo")
    const first = published(fileData)
    const last = fileData.dates?.modified

    return (
      <div class="intro">
        {folder && (
          <p class="intro-area" lang="en">
            <a href={resolveRelative(slug, folder.slug!)}>{folder.frontmatter?.title}</a>
          </p>
        )}
        <h1>{title}</h1>
        <p class="intro-meta">
          <time datetime={isoDay(first)}>{readableDay(first, t.locale)}</time>
          {isoDay(last) > isoDay(first) && (
            <span>
              {t.updated} <time datetime={isoDay(last)}>{readableDay(last, t.locale)}</time>
            </span>
          )}
          <span>{t.minutes(Math.ceil(readingTime(fileData.text ?? "").minutes))}</span>
        </p>
        <section class="answer" aria-label={t.short}>
          <dl>
            {answer.map(([label, value]) => (
              <div>
                <dt>{label}</dt>
                <dd>{value}</dd>
              </div>
            ))}
            {result && (
              <div class="answer-result">
                <dt>{t.result}</dt>
                <dd>{result}</dd>
              </div>
            )}
            {answer.length === 0 && !result && (
              <div>
                <dt>{t.short}</dt>
                <dd>{fileData.frontmatter?.description}</dd>
              </div>
            )}
            {techniques.length > 0 && (
              <div class="answer-small">
                <dt>{t.techniques}</dt>
                <dd>
                  <ul>
                    {techniques.map(({ id, name, url }) => (
                      <li>
                        <a href={url}>{name}</a> {id}
                      </li>
                    ))}
                  </ul>
                </dd>
              </div>
            )}
            {tools.length > 0 && (
              <div class="answer-small">
                <dt>{t.tools}</dt>
                <dd>{tools.join(", ")}</dd>
              </div>
            )}
            {source && (
              <div class="answer-small">
                <dt>{t.source}</dt>
                <dd>{source}</dd>
              </div>
            )}
          </dl>
          {repo && (
            <a class="button" href={repo}>
              {t.code}
            </a>
          )}
        </section>
      </div>
    )
  }

  PageIntro.afterDOMLoaded = script
  return PageIntro
}) satisfies QuartzComponentConstructor
