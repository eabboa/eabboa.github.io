import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { list, text } from "../util/records"
import { Hills } from "./Scenery"

// Reads its text from the frontmatter of content/index.md:
// intro, availability, email, and credentials as "Name | what it is | month and year | link"
export default (() => {
  const HomeHero: QuartzComponent = ({ fileData }: QuartzComponentProps) => {
    const email = text(fileData, "email")
    return (
      <section class="hero dusk" data-road="hero">
        <Hills seed="hero" />
        <div class="hero-words">
          <h1>{fileData.frontmatter?.title}</h1>
          <p class="hero-intro">{text(fileData, "intro")}</p>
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
            const [name, what, , link] = line.split("|").map((part) => part.trim())
            return (
              <li>
                {link ? (
                  <a href={link} title={`Verify ${name}`}>
                    {name}
                  </a>
                ) : (
                  <strong>{name}</strong>
                )}
                <span>{what}</span>
              </li>
            )
          })}
        </ul>
      </section>
    )
  }
  return HomeHero
}) satisfies QuartzComponentConstructor
