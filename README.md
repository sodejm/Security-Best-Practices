#Security Best Practices
A Security and Privacy Guide for non-technical users

##About

This guide is intended to help people who care about their online security and privacy but aren't computer and security experts. Its intention is to provide real world guidance that can be applied immeidately in a non-threatinging way. 

##Goals

Often with security and privacy concerns there exist trade-offs with usability and complexity. The most secure user is often the one who doesn't use the Internet, but if you would like to climb out from under your rock to join the rest of us on the Internet, this guide is here to help you. Getting to a point where you can be reasonably confident in your personal security and privacy online can take a some effort, due diligence, and technical vigilance, but you'll find it achievable.

##Advice

All of the items in this guide can be overwhelming. Don't treat these items as hard and fast rules to tackle all at once, rather over time do your best to improve your overall personal security and privacy by implementing and trying out more of these practices. Once you have tried many of them out, you can then decide for yourself what your security and privacy needs are compared to the relative inconvenience and acceptance for the listed threats.

##Contributing

If you are a computer or security expert, or if you see things that could be improved as you implement these practices in your day to day life please let us know by submitting a github issue to the project.

##The Security Best Practices Guide
https://github.com/SecurityInnovation/Security-Best-Practices/wiki

## Software bill of materials

[The CycloneDX SBOM](sbom.cdx.json) records the tracked Markdown files on
`master` and their SHA-256 hashes. This branch contains a guide and its license,
with no application dependencies. The inventory excludes the SBOM tooling,
the upstream wiki, and the separate legacy `gh-pages` branch.

Stage changes to the guide before running `python3 scripts/sbom.py`, then stage
and commit `sbom.cdx.json` with them. Run `python3 scripts/sbom.py --check` to
verify the inventory. If a change introduces tracked files other than Markdown
or the SBOM tooling, update the inventory's coverage before merging.
