import { QuartzPluginData } from "../plugins/vfile"
import { FullSlug, joinSegments, pathToRoot, resolveRelative } from "../util/path"
import { list, pairs, shortTitle, text } from "../util/records"

/**
 * Projects with a picture. `cover` in the frontmatter is a 960 x 540 image,
 * a project without one shows its `steps` ("Step | detail") instead.
 */
export const ProjectCards = ({
  files,
  from,
  level = "h3",
}: {
  files: QuartzPluginData[]
  from: FullSlug
  level?: "h2" | "h3"
}) => {
  const Heading = level
  return (
    <ul class="project-cards">
      {files.map((file) => {
        const cover = text(file, "cover")
        return (
          <li>
            <a href={resolveRelative(from, file.slug!)}>
              <div class="cover">
                {cover ? (
                  <img
                    src={joinSegments(pathToRoot(from), cover)}
                    alt=""
                    width={960}
                    height={540}
                    decoding="async"
                  />
                ) : (
                  <ol>
                    {pairs(file, "steps").map(([step, detail]) => (
                      <li>
                        <b>{step}</b>
                        <span>{detail}</span>
                      </li>
                    ))}
                  </ol>
                )}
              </div>
              <Heading>{shortTitle(file)}</Heading>
              <p>{text(file, "summary") ?? file.frontmatter?.description}</p>
              <p class="with">{list(file, "tools").join(", ")}</p>
            </a>
          </li>
        )
      })}
    </ul>
  )
}
