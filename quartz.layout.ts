import { PageLayout, SharedLayout } from "./quartz/cfg"
import * as Component from "./quartz/components"

// components shared across all pages
export const sharedPageComponents: SharedLayout = {
  head: Component.Head(),
  header: [Component.TopBar()],
  afterBody: [Component.RelatedPosts()],
  footer: Component.Footer({
    email: "enesardabaydas@gmail.com",
    message:
      "I'm open to remote part-time work in security operations, identity and Microsoft 365.",
    links: {
      LinkedIn: "https://linkedin.com/in/enesardabaydas",
      GitHub: "https://github.com/eabboa",
      "RSS feed": "/index.xml",
    },
  }),
}

const isHome = (page: { fileData: { slug?: string } }) => page.fileData.slug === "index"

// components for pages that display a single page (e.g. a single note)
export const defaultContentPageLayout: PageLayout = {
  beforeBody: [
    Component.ConditionalRender({ component: Component.HomeHero(), condition: isHome }),
    Component.ConditionalRender({ component: Component.HomeWork(), condition: isHome }),
    Component.ConditionalRender({
      component: Component.PageIntro(),
      condition: (page) => !isHome(page),
    }),
  ],
  left: [],
  right: [
    Component.ConditionalRender({
      component: Component.TableOfContents(),
      condition: (page) => !isHome(page),
    }),
  ],
}

// components for pages that display lists of pages  (e.g. tags or folders)
export const defaultListPageLayout: PageLayout = {
  beforeBody: [Component.PageIntro()],
  left: [],
  right: [],
}
