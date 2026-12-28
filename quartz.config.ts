import { QuartzConfig } from "./quartz/cfg"
import * as Plugin from "./quartz/plugins"
import { shareCard } from "./quartz/util/shareCard"

/**
 * Quartz 4 Configuration
 *
 * See https://quartz.jzhao.xyz/configuration for more information.
 */
const config: QuartzConfig = {
  configuration: {
    pageTitle: "Enes Arda Baydaş",
    pageTitleSuffix: "",
    enableSPA: true,
    enablePopovers: true,
    analytics: {
      provider: "plausible",
    },
    locale: "en-US",
    baseUrl: "enesardabaydas.dev",
    ignorePatterns: ["private", "templates", ".obsidian", "**/*.py"],
    defaultDateType: "published",
    theme: {
      // the font files are in quartz/static/fonts, so no visitor data goes to Google
      fontOrigin: "local",
      cdnCaching: false,
      typography: {
        header: "Mona Sans",
        body: "Mona Sans",
        code: "JetBrains Mono",
      },
      colors: {
        lightMode: {
          light: "#f6f7f6",
          lightgray: "#d9dfe1",
          gray: "#586673",
          darkgray: "#2f3d49",
          dark: "#0b1622",
          secondary: "#8f4410",
          tertiary: "#64300b",
          highlight: "#e9edee",
          textHighlight: "#ffd99a88",
        },
        darkMode: {
          light: "#060b13",
          lightgray: "#1c2836",
          gray: "#8c9db1",
          darkgray: "#c2ced9",
          dark: "#eef4f8",
          secondary: "#ffc46b",
          tertiary: "#ffdca6",
          highlight: "#101a27",
          textHighlight: "#b3862f88",
        },
      },
    },
  },
  plugins: {
    transformers: [
      Plugin.FrontMatter(),
      Plugin.CreatedModifiedDate({
        priority: ["frontmatter", "git", "filesystem"],
      }),
      Plugin.SyntaxHighlighting({
        theme: {
          light: "github-light-high-contrast",
          dark: "github-dark-high-contrast",
        },
        keepBackground: false,
      }),
      Plugin.ObsidianFlavoredMarkdown({ enableInHtmlEmbed: false }),
      Plugin.GitHubFlavoredMarkdown(),
      Plugin.TableOfContents(),
      Plugin.CrawlLinks({ markdownLinkResolution: "shortest" }),
      Plugin.Description(),
      Plugin.ImageSize(),
    ],
    filters: [Plugin.RemoveDrafts()],
    emitters: [
      Plugin.AliasRedirects(),
      Plugin.ComponentResources(),
      Plugin.ContentPage(),
      Plugin.FolderPage(),
      Plugin.TagPage(),
      Plugin.ContentIndex({
        enableSiteMap: true,
        enableRSS: true,
      }),
      Plugin.Assets(),
      Plugin.Static(),
      Plugin.Favicon(),
      Plugin.NotFoundPage(),
      Plugin.CustomOgImages({ imageStructure: shareCard }),
    ],
  },
}

export default config
