import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { FullSlug, pathToRoot } from "../util/path"
import { pairs, text } from "../util/records"

// The card on the left of every page. Its text comes from the frontmatter of content/index.md:
// role, linkedin, github, email and details as "Label | text"
export default (() => {
  const ProfileCard: QuartzComponent = ({ allFiles, cfg, fileData }: QuartzComponentProps) => {
    const slug = fileData.slug! as FullSlug
    const isHome = slug === "index"
    const home = allFiles.find((f) => f.slug === "index")
    if (!home) return null
    const Name = isHome ? "h1" : "p"
    const email = text(home, "email")
    return (
      <header class="card" lang="en">
        <div class="card-top">
          <a class="initials" href={slug === "404" ? "/" : pathToRoot(slug)} aria-label="Home page">
            EB
          </a>
          <div>
            <Name class="card-name">
              {isHome ? (
                cfg.pageTitle
              ) : (
                <a href={slug === "404" ? "/" : pathToRoot(slug)}>{cfg.pageTitle}</a>
              )}
            </Name>
            <p class="card-role">{text(home, "role")}</p>
          </div>
        </div>
        <dl>
          {email && (
            <div>
              <dt>Email</dt>
              <dd>
                <a href={`mailto:${email}`}>{email}</a>
              </dd>
            </div>
          )}
          {pairs(home, "details").map(([label, value]) => (
            <div>
              <dt>{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
        <p class="card-links">
          <a class="button" href={text(home, "linkedin")}>
            LinkedIn
          </a>
          <a class="button plain" href={text(home, "github")}>
            GitHub
          </a>
        </p>
      </header>
    )
  }
  return ProfileCard
}) satisfies QuartzComponentConstructor
