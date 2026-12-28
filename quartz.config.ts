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
          light: "#ffffff",
          lightgray: "#d8dfea",
          gray: "#5c6b85",
          darkgray: "#33415c",
          dark: "#14213d",
          secondary: "#0a56b8",
          tertiary: "#083f87",
          highlight: "#eef2f8",
          textHighlight: "#fff23688",
        },
        darkMode: {
          light: "#131a2b",
          lightgray: "#2e3a55",
          gray: "#94a2bf",
          darkgray: "#c8d1e3",
          dark: "#f1f4fb",
          secondary: "#8fbcff",
          tertiary: "#b8d4ff",
          highlight: "#1c2539",
          textHighlight: "#b3aa0288",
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
