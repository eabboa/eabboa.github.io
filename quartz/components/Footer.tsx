import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"

interface Options {
  email: string
  message: string
  links: Record<string, string>
}

export default ((opts?: Options) => {
  const Footer: QuartzComponent = ({ fileData }: QuartzComponentProps) => {
    const turkish = fileData.frontmatter?.lang === "tr"
    return (
      <footer class="contact" id="contact">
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
      </footer>
    )
  }
  return Footer
}) satisfies QuartzComponentConstructor
