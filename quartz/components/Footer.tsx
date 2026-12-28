import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import { attackVersion, text } from "../util/records"

export default (() => {
  const Footer: QuartzComponent = ({ allFiles }: QuartzComponentProps) => {
    const home = allFiles.find((f) => f.slug === "index")
    const email = home && text(home, "email")
    return (
      <footer lang="en">
        <p>
          {email && <a href={`mailto:${email}`}>{email}</a>}
          <a href="/index.xml">RSS feed</a>
        </p>
        <p class="notice">
          Technique names follow ATT&CK v{attackVersion}. ATT&CK is a registered trademark of The
          MITRE Corporation.
        </p>
      </footer>
    )
  }
  return Footer
}) satisfies QuartzComponentConstructor
