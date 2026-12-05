/**
 * Where Qalaa's installers are published: the repository's GitHub Releases.
 * "latest" always points at the newest published release; GitHub answers
 * "Not Found" until the first release exists.
 */
export const RELEASES_REPOSITORY = "Kha-d06/Project-A";
export const LATEST_RELEASE_URL = `https://github.com/${RELEASES_REPOSITORY}/releases/latest`;
export const LATEST_CHECKSUMS_URL = `https://github.com/${RELEASES_REPOSITORY}/releases/latest/download/SHA256SUMS.txt`;
