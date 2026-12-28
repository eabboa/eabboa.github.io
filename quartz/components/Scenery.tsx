import { Hit, hillPath, lightOf, nameSide, trailPath } from "../util/trails"

/** Hills on the horizon, back to front */
export const Hills = ({ seed }: { seed: string }) => (
  <svg class="hills" viewBox="0 0 1440 200" preserveAspectRatio="none" aria-hidden="true">
    <path class="hill-far" d={hillPath(seed + "far", 142, 62, 5)} />
    <path class="hill-mid" d={hillPath(seed + "mid", 168, 36, 5)} />
    <path class="hill-near" d={hillPath(seed + "near", 188, 16, 5, 216)} />
  </svg>
)

const rgb = (area: string) => `rgb(${lightOf(area).join(" ")})`

/** The trail of one investigation across the page, with its techniques written beside it */
export const TrailBand = ({ area, hits: mapped }: { area: string; hits: Hit[] }) => {
  // there is no tactic axis on this page, so the points share the width evenly
  const last = mapped.length - 1
  const hits = mapped.map((hit, i) => ({
    ...hit,
    u: last ? 0.1 + (0.8 * i) / last : 0.56,
    v: last ? hit.v : 0.24,
  }))
  const d = trailPath(hits, 1440, 300, last ? 0.62 : 0.95, last ? 0.38 : 0.8)
  return (
    <div class="trail-band" style={{ "--light-trail": rgb(area) }}>
      <svg viewBox="0 0 1440 300" preserveAspectRatio="none" aria-hidden="true">
        <path class="trail-haze" d={d} />
        <path class="trail-glow" d={d} />
        <path class="trail-line" d={d} />
        <path class="trail-core" d={d} />
      </svg>
      <ul aria-label="MITRE ATT&CK techniques">
        {hits.map((hit, i) => (
          <li
            class={nameSide(hits, i)}
            style={{ left: `${(hit.u * 100).toFixed(2)}%`, top: `${(hit.v * 100).toFixed(2)}%` }}
            data-step={i}
          >
            <a href={`https://attack.mitre.org/techniques/${hit.id.replace(".", "/")}/`}>
              {hit.name}
            </a>
          </li>
        ))}
      </ul>
    </div>
  )
}

/** Thumbnail of a trail for lists */
export const TrailMark = ({ area, hits }: { area: string; hits: Hit[] }) => (
  <svg
    class="trail-mark"
    viewBox="0 0 160 44"
    aria-hidden="true"
    style={{ "--light-trail": rgb(area) }}
  >
    <path class="trail-glow" d={trailPath(hits, 160, 44, 0.62, 0.38)} />
    <path class="trail-line" d={trailPath(hits, 160, 44, 0.62, 0.38)} />
    {hits.map((hit) => (
      <circle cx={hit.u * 160} cy={hit.v * 44} r="2" />
    ))}
  </svg>
)
