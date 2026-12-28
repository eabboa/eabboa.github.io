import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { list, text } from "../util/records"

// Reads its text from the frontmatter of content/index.md:
// intro, availability, email, and credentials as "Name | what it is | month and year | link"
export default (() => {
  const HomeHero: QuartzComponent = ({ fileData }: QuartzComponentProps) => {
    const email = text(fileData, "email")
    return (
      <div class="hero">
        <h1>{fileData.frontmatter?.title}</h1>
        <div class="hero-about">
          <p class="hero-intro">{text(fileData, "intro")}</p>
          <p class="hero-now">{text(fileData, "availability")}</p>
          <p class="hero-links">
            {email && (
              <a class="button" href={`mailto:${email}`}>
                Email me
              </a>
            )}
            <a href="https://linkedin.com/in/enesardabaydas">LinkedIn</a>
            <a href="https://github.com/eabboa">GitHub</a>
          </p>
        </div>
        <ul class="credentials" aria-label="Certifications">
          {list(fileData, "credentials").map((line) => {
            const [name, what, when, link] = line.split("|").map((part) => part.trim())
            return (
              <li>
                <span class="credential-name">{name}</span>
                <span class="credential-what">{what}</span>
                <span class="credential-when">{when}</span>
                {link && (
                  <a href={link} aria-label={`Verify ${name}`}>
                    Verify
                  </a>
                )}
              </li>
            )
          })}
        </ul>
      </div>
    )
  }
  return HomeHero
}) satisfies QuartzComponentConstructor
