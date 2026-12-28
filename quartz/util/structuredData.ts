import { QuartzPluginData } from "../plugins/vfile"

const SITE = "https://enesardabaydas.dev/"
const PERSON_ID = `${SITE}#person`

const person = {
  "@type": "Person",
  "@id": PERSON_ID,
  name: "Enes Arda Baydaş",
  alternateName: "Enes Arda Baydas",
  url: SITE,
  sameAs: ["https://www.linkedin.com/in/enesardabaydas", "https://github.com/eabboa"],
  affiliation: { "@type": "CollegeOrUniversity", name: "Marmara University" },
  knowsAbout: [
    "Microsoft Entra ID",
    "Microsoft Sentinel",
    "Identity and access management",
    "SOC automation",
    "Threat hunting",
  ],
}

// JSON-LD for Google: who the site belongs to on the home page, article data elsewhere
export function buildStructuredData(
  fileData: QuartzPluginData,
  url: string,
  title: string,
  description: string,
  isArticle: boolean,
): string {
  const graph: object[] = []
  if (fileData.slug === "index") {
    graph.push(
      { "@type": "WebSite", "@id": `${SITE}#website`, name: person.name, url: SITE },
      { "@type": "ProfilePage", url, mainEntity: { "@id": PERSON_ID } },
      person,
    )
  } else {
    const folder = fileData.slug!.split("/")[0]
    const crumbs = [
      { "@type": "ListItem", position: 1, name: "Home", item: SITE },
      {
        "@type": "ListItem",
        position: 2,
        name: folder.replaceAll("-", " "),
        item: `${SITE}${folder}/`,
      },
    ]
    if (isArticle) {
      crumbs.push({ "@type": "ListItem", position: 3, name: title, item: url })
      graph.push({
        "@type": "BlogPosting",
        headline: title,
        description,
        url,
        mainEntityOfPage: url,
        image: `${SITE}${fileData.slug}-og-image.webp`,
        inLanguage: fileData.frontmatter?.lang ?? "en",
        datePublished: fileData.dates?.published?.toISOString(),
        dateModified: fileData.dates?.modified?.toISOString(),
        author: { "@type": "Person", "@id": PERSON_ID, name: person.name, url: SITE },
      })
    }
    graph.push({ "@type": "BreadcrumbList", itemListElement: crumbs })
  }
  return JSON.stringify({ "@context": "https://schema.org", "@graph": graph }).replaceAll(
    "<",
    "\\u003c",
  )
}
