# nandynarwhals-blog

The Nandy Narwhals and Dystopian Narwhals Information Security Blog for CTFs and Research

Built with [Jekyll 4](https://jekyllrb.com) and the
[Minimal Mistakes](https://mmistakes.github.io/minimal-mistakes/) theme (as a gem),
and deployed to GitHub Pages by `.github/workflows/pages.yml`.

## Local development

Requires the Ruby version in `.ruby-version` (e.g. `brew install ruby`).

```sh
bundle install
bundle exec jekyll serve      # http://127.0.0.1:4000
```

## Customisations

Only the parts that differ from the theme live in this repo:

- `assets/css/main.scss`: font sizes, sidebar width and the Tango syntax colours.
- `_layouts/home.html`: lists posts tagged `sticky` above the recent posts.
