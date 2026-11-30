<a name="unreleased"></a>
## [Unreleased]


<a name="v0.4.0"></a>
## v0.4.0 - 2026-11-27
### Features

- Copy allowlisted namespace and workload labels into tags
- Tag every runtime test with its report kind
- Read the body of a new report version only
- Strip managedFields from the cached objects
- Close a test with one empty reimport
- Skip reports already uploaded after a restart
- Close tests only for gone workloads and containers
- Send the full reimport request with test tags
- Own and close tests by namespace product
- Write namespace products without KubeRocketCI input
- Skip a broken Trivy Operator report
- Send the service of a reimport request when set
- Import Trivy Operator reports of all namespaces into DefectDojo

### Bug Fixes

- Retry signature and Rekor lookups in the release workflow
- Apply the code rules found by the codebase review
- Log a close only when the test has active findings
- Drop repeated report entries before the upload
- Version of a digest-only image is its digest
- Retry rejected reports and align names with the glossary
- Update golang.org/x/net to v0.62.0 and Go to 1.27.4
- Handle a partial report listing and a too short resync period

### Code Refactoring

- Read the workload component from the resolver lists

### Testing

- Ground the fake DefectDojo in recorded answers
- Make the cancelled reimport wait deterministic
- Model the DefectDojo reimport contract in the fake

### Routine

- Update current development version
- Lint shadowed predeclared identifiers
- Classify tests and contract tooling as Sonar tests
- Update current development version
- Update current development version
- Pass the KubeRocketCI review: Sonar complexity and race tests
- Deploy only through the chart and test its rendering
- Add license and README

### Documentation

- Add the code rules a review checks
- Describe the DefectDojo token options and 3.5.200 or later
- State that rootfs and filesystem modes skip CronJobs
- Test and recommend DefectDojo 3.5.200
- Target DefectDojo 3.5.200 only
- Pin upstream versions and slim the agent guide
- Clarify product tag repair and scale to zero
- Align ADRs with DefectDojo import behavior
- Add glossary, ADRs and agent skills config
- Shorten the README and add a security model


[Unreleased]: https://github.com/KubeRocketCI/krci-security-operator/compare/v0.4.0...HEAD
