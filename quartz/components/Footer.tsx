import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { Hills } from "./Scenery"
// @ts-ignore
import script from "./scripts/road.inline"

interface Options {
  email: string
  message: string
  links: Record<string, string>
}

// The end of every page: first light, and the same road
export default ((opts?: Options) => {
  const Footer: QuartzComponent = ({ fileData }: QuartzComponentProps) => {
    const turkish = fileData.frontmatter?.lang === "tr"
    return (
      <footer class="contact" id="contact">
        <div class="dawn" data-road="dawn">
          <Hills seed="dawn" />
        </div>
        <canvas id="road" aria-hidden="true"></canvas>
        <div class="contact-words">
          <h2>{turkish ? "Bana ulaşın" : "Get in touch"}</h2>
          {!turkish && <p>{opts?.message}</p>}
          <p class="contact-email">
            <a href={`mailto:${opts?.email}`}>{opts?.email}</a>
          </p>
          <ul>
            {Object.entries(opts?.links ?? {}).map(([text, link]) => (
              <li>
                <a href={link}>{text}</a>
              </li>
            ))}
          </ul>
        </div>
      </footer>
    )
  }
  Footer.afterDOMLoaded = script
  return Footer
}) satisfies QuartzComponentConstructor
