package shared.checks

publishable(path) if {
    glob.match("docs/{guides,reference}/**", ["/"], path)
    endswith(path, ".md")
}

supported(version, minimum) if {
    semver.is_valid(version)
    semver.compare(version, minimum) >= 0
}
