import { QuartzPluginData } from "../plugins/vfile"
import { text } from "../util/records"
import { seeded } from "../util/trails"

// Each picture shows how the project works, drawn with the same lights as the road.
// Pick one with `art` in the frontmatter: lifecycle, gate, sort or repair. Others get a road.

type Line = { d: string; c: string; dim?: number; w?: number; run?: number }
const warm = "#ffbe54"
const white = "#ffe8ce"
const red = "#ff482e"
const blue = "#70c4ff"
const green = "#54e6b8"

const Lines = ({ lines }: { lines: Line[] }) => (
  <>
    <g filter="url(#haze)" opacity=".75">
      {lines.map((l) => (
        <path d={l.d} stroke={l.c} stroke-width={(l.w ?? 2) * 5} opacity={(l.dim ?? 1) * 0.5} />
      ))}
    </g>
    {lines.map((l) => (
      <path d={l.d} stroke={l.c} stroke-width={l.w ?? 2} opacity={l.dim ?? 1} />
    ))}
    {lines
      .filter((l) => l.run)
      .map((l) => (
        <path
          class="run"
          d={l.d}
          pathLength={100}
          stroke="#fff"
          stroke-width={(l.w ?? 2) * 1.3}
          style={{
            animationDuration: `${l.run}s`,
            animationDelay: `-${(l.run! * 0.37).toFixed(1)}s`,
          }}
        />
      ))}
  </>
)

const Dot = ({ x, y, c }: { x: number; y: number; c: string }) => (
  <>
    <circle cx={x} cy={y} r="26" fill={c} opacity=".28" filter="url(#haze)" />
    <circle cx={x} cy={y} r="7" fill={c} />
    <circle cx={x} cy={y} r="3" fill="#fff" />
  </>
)

const Note = ({ x, y, children }: { x: number; y: number; children: string }) => (
  <text x={x} y={y}>
    {children}
  </text>
)

// 12 people in three departments: one arrives, one changes department, one leaves
function Lifecycle() {
  const sway = (y: number, k: number) =>
    `C260 ${y - 46 + k * 3} 420 ${y + 40 - k * 2} 640 ${y} S1040 ${y - 36 + k * 4} 1240 ${y - 8}`
  const lanes = [112, 204, 296]
  const colours = [warm, blue, white]
  const lines: Line[] = []
  lanes.forEach((lane, i) => {
    for (let k = 0; k < 3; k++) {
      const y = lane + (k - 1) * 15
      lines.push({
        d: `M-40 ${y + 10}${sway(y, k)}`,
        c: colours[i],
        dim: 0.62,
        run: k === 1 ? 9 + i * 2 : 0,
      })
    }
  })
  lines.push({ d: `M176 256C260 262 330 236 470 230S900 206 1240 220`, c: blue, w: 3, run: 7 })
  lines.push({
    d: `M-40 92C240 60 420 142 590 134S800 262 960 268S1140 262 1240 262`,
    c: warm,
    w: 3,
    run: 8,
  })
  lines.push({ d: `M-40 336C220 292 460 350 640 334S760 340 812 344`, c: red, w: 3 })
  return (
    <>
      <Lines lines={lines} />
      <Dot x={176} y={256} c={blue} />
      <Dot x={812} y={344} c={red} />
      <Note x={84} y={264}>
        joins
      </Note>
      <Note x={744} y={170}>
        moves
      </Note>
      <Note x={838} y={352}>
        leaves, access cut
      </Note>
    </>
  )
}

// Many signals become one case, and the case waits for a person
function Gate() {
  const lines: Line[] = []
  const random = seeded("gate")
  for (let i = 0; i < 15; i++) {
    const y = 40 + i * 30
    lines.push({
      d: `M-40 ${y + (random() - 0.5) * 24}C200 ${y} 300 ${y + (random() - 0.5) * 60} 470 ${250 + (i - 7) * 5}S640 250 700 250`,
      c: i % 5 === 1 ? red : i % 3 === 0 ? warm : blue,
      dim: 0.6,
      run: i % 4 === 0 ? 6 + i * 0.4 : 0,
    })
  }
  lines.push({ d: "M690 250H880", c: white, w: 5 })
  return (
    <>
      <Lines lines={lines} />
      <path class="ahead" d="M916 250H1240" stroke={white} stroke-width="3" />
      <path d="M898 150V350" stroke={green} stroke-width="16" opacity=".5" filter="url(#haze)" />
      <path d="M898 150V350" stroke={green} stroke-width="4" />
      <Note x={712} y={140}>
        analyst approves
      </Note>
    </>
  )
}

// Mail comes in mixed and leaves in two lanes
function Sort() {
  const lines: Line[] = []
  const random = seeded("sort")
  for (let i = 0; i < 14; i++) {
    const bad = i % 3 === 0
    const y = 34 + i * 27
    const lane = (bad ? 300 : 116) + (random() - 0.5) * 54
    lines.push({
      d: `M-40 ${y}C220 ${y + (random() - 0.5) * 70} 380 ${212 + (i - 7) * 4} 560 ${212 + (i - 7) * 2.4}S880 ${lane} 1240 ${lane + (random() - 0.5) * 20}`,
      c: bad ? red : i % 2 ? green : blue,
      dim: 0.75,
      run: i % 4 === 1 ? 7 + i * 0.3 : 0,
    })
  }
  return (
    <>
      <Lines lines={lines} />
      <Note x={778} y={70}>
        benign
      </Note>
      <Note x={748} y={362}>
        malicious
      </Note>
    </>
  )
}

// The connection breaks at one layer, and the script finds a way around the gap
function Repair() {
  const base = "C120 250 160 190 240 190S360 310 440 310S520 250 560 250"
  return (
    <>
      <Lines
        lines={[
          { d: `M-40 250${base}`, c: blue, w: 3 },
          {
            d: "M700 250C740 250 780 190 860 190S980 310 1060 310S1180 250 1240 250",
            c: blue,
            w: 3,
          },
          { d: "M560 250C590 250 590 400 630 400S670 250 700 250", c: green, w: 3, run: 4 },
        ]}
      />
      <Dot x={560} y={250} c={red} />
      <Dot x={700} y={250} c={green} />
      <Note x={520} y={214}>
        breaks
      </Note>
      <Note x={680} y={430}>
        repaired
      </Note>
    </>
  )
}

function Road({ seed }: { seed: string }) {
  const random = seeded(seed)
  const a = 120 + random() * 220
  const b = 160 + random() * 200
  const lines: Line[] = []
  for (let i = 0; i < 11; i++) {
    const k = i - 5
    lines.push({
      d: `M-40 ${a + k * 17}C260 ${a - 120 + k * 12} 460 ${b + 170 + k * 7} 700 ${b + k * 9}S1080 ${a + k * 20} 1240 ${a - 30 + k * 15}`,
      c: [warm, white, red, blue, green][i % 5],
      dim: 0.7,
      run: i % 4 === 0 ? 7 + i * 0.5 : 0,
    })
  }
  return <Lines lines={lines} />
}

export const ProjectArt = ({ file }: { file: QuartzPluginData }) => {
  const art = text(file, "art")
  return (
    <svg
      class="project-art"
      viewBox="0 0 1200 520"
      preserveAspectRatio="xMidYMid slice"
      fill="none"
      stroke-linecap="round"
      aria-hidden="true"
    >
      <defs>
        <filter id="haze" x="-20%" y="-60%" width="140%" height="220%">
          <feGaussianBlur stdDeviation="12" />
        </filter>
      </defs>
      {art === "lifecycle" ? (
        <Lifecycle />
      ) : art === "gate" ? (
        <Gate />
      ) : art === "sort" ? (
        <Sort />
      ) : art === "repair" ? (
        <Repair />
      ) : (
        <Road seed={file.slug ?? ""} />
      )}
    </svg>
  )
}
