// Jenkins-first build, scan, evidence and candidate verification pipeline.
// Protected jobs only. See docs/SSDLC-SPEC.md for execution and migration contract.
// Loads the shared library registered in Jenkins as 'dev-sec'.
// CUSTOMIZE: pin a released version, for example @Library('dev-sec@v1.0.0') _
@Library('dev-sec') _

// CUSTOMIZE: values applied on top of .pipeline/config.yml.
// 'checkout' must be set here (not in config.yml) when the job is not a
// "Pipeline script from SCM" job, because it runs before the repository is available.
// Example:
//   checkout: [gitUrl: 'https://git.example.com/team/app.git', branch: 'main', credentialsId: 'git-read-only']
def DEVSEC_OVERRIDES = [:]
// Set only in an administrator-controlled job/Jenkinsfile, never from app parameters.
def DEVSEC_POLICY_CREDENTIAL_ID = 'devsec-policy-sample'

// Filled in by the 'Load Configuration' stage: [config: Map, plan: Map, digestRef: String]
def DEVSEC = [:]
def LEDGER = new com.abluva.StageLedger()
def WORKSPACE_OWNED = false


pipeline {

    // CUSTOMIZE: use an agent label that has Docker, cosign and bash, e.g. agent { label 'docker' }
    agent { label 'devsec-build' }

    // Build hygiene. CUSTOMIZE: adjust retention and the overall timeout.
    options {
        timestamps()
        skipDefaultCheckout(true)
        disableConcurrentBuilds()
        disableRestartFromStage()
        disableResume() // Fail closed after controller restart; reconcile external effects before a new run.

        // Configure Discard old builds on this trusted Jenkins job; see SSDLC-SPEC.
        timeout(time: 120, unit: 'MINUTES')
    }

    // Build parameters. Empty values and DEFAULT keep the value from .pipeline/config.yml.
    parameters {
        string(name:'EXPECTED_LIBRARY_CONTENT', defaultValue:'', description:'Candidate smoke: expected CI-verified library source fingerprint')
        string(name: 'APP_NAME', defaultValue: '', description: 'Image repository name, e.g. team/service (appName)')
        string(name: 'DOCKER_REGISTRY', defaultValue: '', description: 'Registry host and path, e.g. registry.example.com/team (dockerRegistry). Empty: no push, no signing')
        string(name: 'EXISTING_IMAGE_REF', defaultValue: '', description: 'Existing OCIR image repo@sha256:digest for IMAGE_SCAN_ONLY')
        string(name: 'IMAGE_TAG', defaultValue: '', description: 'Image tag (imageTag), default latest')
        string(name: 'DEFECTDOJO_URL', defaultValue: '', description: 'DefectDojo base URL, e.g. http://dojo.internal:8080 (defectDojo.url)')
        string(name: 'ENGAGEMENT_ID', defaultValue: '', description: 'DefectDojo engagement id (defectDojo.engagementId)')
        choice(name: 'ENABLE_DAST', choices: ['DEFAULT', 'true', 'false'], description: 'Run the OWASP ZAP stage (dast.enabled)')
        string(name: 'DAST_TARGET_URL', defaultValue: '', description: 'URL scanned by OWASP ZAP (dast.targetUrl)')
        choice(name: 'RUN_MODE', choices: ['DEFAULT', 'FULL', 'SCAN_ONLY', 'QUICK', 'INTERNAL_TEST', 'SBOM_ONLY', 'IMAGE_SCAN_ONLY'],
               description: 'FULL: configured stages. SCAN_ONLY: source scans only. QUICK: build and tests. INTERNAL_TEST: local build/test. SBOM_ONLY: source inventory only. IMAGE_SCAN_ONLY: immutable existing image assessment.')
        choice(name: 'PLATFORMS', choices: ['DEFAULT', 'native', 'linux/amd64', 'linux/arm64', 'linux/amd64,linux/arm64'], description: 'Target platforms; local runs support one platform')
        booleanParam(name: 'PLAN_ONLY', defaultValue: false, description: 'Resolve configuration and validate policy, then stop before any build, scan or publication')
        choice(name: 'CACHE_POLICY', choices: ['DEFAULT', 'normal', 'refresh', 'off'], description: 'Normal cache, refresh base image, or rebuild without cache')
        // Reuse only verified source inventory in a NEW run, never skip security gates.
        choice(name: 'RESUME', choices: ['DEFAULT', 'true', 'false'],
               description: 'true: reuse verified pinned source inventory if available; security scans rerun')
    }

    // SonarQube tooling is resolved only when its stage is enabled.

    stages {

        // Git Checkout. Uses 'checkout scm' unless DEVSEC_OVERRIDES.checkout.gitUrl is set.
        stage('Git Checkout') {
            steps {
                script {
                    devSecStage(LEDGER, 'checkout') {
                        if (fileExists('.devsec-unfinalized')) {
                            error('DEVSEC-WORKSPACE: previous run left unfinalized evidence; recover/archive it and clear this workspace through an administrator before rerunning')
                        }
                        deleteDir() // isolated clean workspace; never reuse stale evidence
                        writeFile file: '.devsec-unfinalized', text: "${env.BUILD_TAG ?: 'unknown build'}\n"
                        WORKSPACE_OWNED = true
                        Map co = (DEVSEC_OVERRIDES.checkout ?: [:]) as Map
                        Map scmVars
                        String detail
                        dir('source') {
                        if (co.gitUrl) {
                            Map gitArgs = [url: co.gitUrl, branch: co.branch ?: 'main']
                            if (co.credentialsId) {
                                gitArgs.credentialsId = co.credentialsId
                            }
                            scmVars = git(gitArgs) as Map
                            detail = "${co.gitUrl} (${gitArgs.branch})".toString()
                        } else {
                            scmVars = checkout(scm) as Map
                            detail = 'job SCM'
                        }
                        }
                        // An explicit checkout does not export GIT_COMMIT / GIT_URL to env.
                        // Provenance, resume markers, DefectDojo and the GitHub notifier need them.
                        for (String key in ['GIT_COMMIT', 'GIT_URL', 'GIT_BRANCH']) {
                            if (scmVars?.get(key)) {
                                env.setProperty(key, scmVars.get(key).toString())
                            }
                        }
                        return [status: 'SUCCESS', detail: "${detail} at ${env.GIT_COMMIT ?: 'unknown commit'}".toString()]
                    }
                }
            }
        }

        // Resolves .pipeline/config.yml + DEVSEC_OVERRIDES + build parameters and prints the stage plan.
        stage('Load Configuration') {
            steps {
                script {
                    devSecStage(LEDGER, 'config') {
                        String libraryContent = libraryResource('com/abluva/library-content.sha256').trim()
                        if (!(libraryContent ==~ /[0-9a-f]{64}/) || (params.EXPECTED_LIBRARY_CONTENT && params.EXPECTED_LIBRARY_CONTENT != libraryContent)) { error('DEVSEC-LIBRARY: loaded library source fingerprint does not match candidate') }
                        env.DEVSEC_LOADED_LIBRARY_CONTENT = libraryContent
                        echo "[dev-sec] Loaded library source fingerprint: ${libraryContent}"
                        DEVSEC.putAll(loadDevSecConfig(overrides: DEVSEC_OVERRIDES, params: params, policyCredentialId: DEVSEC_POLICY_CREDENTIAL_ID, configFile: 'source/.pipeline/config.yml'))
                        DEVSEC.config.sourceDir = 'source'
                        DEVSEC.config.build = DEVSEC.config.build + [context: 'source/' + DEVSEC.config.build.context, dockerfile: 'source/' + DEVSEC.config.build.dockerfile]
                        sh(label: 'Validate source paths', script: """set -eu
                            python3 -c 'from pathlib import Path; import sys; root=Path("source").resolve(); assert all(Path(p).resolve().is_relative_to(root) for p in sys.argv[1:]), "Build paths escape checkout"' '${DEVSEC.config.build.context}' '${DEVSEC.config.build.dockerfile}'
                        """)
                        env.IMAGE_NAME = DEVSEC.config.imageRef
                        if (!params.PLAN_ONLY && DEVSEC.config.minFreeMiB) {
                            sh(label:'Workspace storage preflight',script: "df -Pk . | awk 'NR==2 {if (\$4 < ${DEVSEC.config.minFreeMiB} * 1024) {print \"Insufficient workspace disk headroom; run maintenance or expand disk\" > \"/dev/stderr\"; exit 1}}'")
                        }
                        if (params.PLAN_ONLY) {
                            echo '[dev-sec] PLAN_ONLY: configuration validated, no execution or publication'
                            for (String name in DEVSEC.plan.keySet()) {
                                if (name != 'checkout') { DEVSEC.plan[name] = [run: false, reason: 'PLAN_ONLY'] }
                            }
                        }
                        return [status: 'SUCCESS', detail: "image ${DEVSEC.config.imageRef}, runMode ${DEVSEC.config.runMode}".toString()]
                    }
                }
            }
        }

        // docker build. CUSTOMIZE: build.dockerfile, build.context, build.buildArgs.
        stage('Build Container Image') {
            when { expression { DEVSEC.plan.build.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'build') {
                        Map built = buildSecure(DEVSEC.config + [scans: ['build']])
                        DEVSEC.receipt = built.receipt
                        if (DEVSEC.config.multiArch) {
                            DEVSEC.config.build = DEVSEC.config.build + [platforms: built.receipt.platforms.collect { it.platform }]
                        }
                        return built
                    }
                }
            }
        }

        // Syft CycloneDX SBOM + Grype vulnerability scan of that SBOM.
        stage('SBOM Generation') {
            when { expression { DEVSEC.plan.sbom.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'sbom') { buildSecure(DEVSEC.config + [scans: ['sbom']]) }
                }
            }
        }

        // ScanCode license and copyright scan.
        stage('License Scan') {
            when { expression { DEVSEC.plan.license.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'license') { buildSecure(DEVSEC.config + [scans: ['license']]) }
                }
            }
        }

        // TruffleHog filesystem secret scan.
        stage('Secret Scan') {
            when { expression { DEVSEC.plan.secrets.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'secrets') { buildSecure(DEVSEC.config + [scans: ['secrets']]) }
                }
            }
        }

        // Gitleaks secret scan (git history when .git exists, otherwise the directory).
        // CUSTOMIZE: gitleaks.failOnLeak: true fails the build on any finding.
        stage('Secret Scan (Gitleaks)') {
            when { expression { DEVSEC.plan.gitleaks.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'gitleaks') { buildSecure(DEVSEC.config + [scans: ['gitleaks'], deferGate: true]) }
                }
            }
        }

        // SonarQube analysis. CUSTOMIZE: sast.serverName, sast.scannerTool, sast.extraArgs
        // (the default keeps the original -Dsonar.java.binaries=.), sast.waitForQualityGate.
        stage('SAST Scan') {
            when { expression { DEVSEC.plan.sast.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'sast') { buildSecure(DEVSEC.config + [scans: ['sast']]) }
                }
            }
        }

        // Trivy filesystem scan (misconfig, vuln). optional iac.failOnSeverity gate.
        stage('IaC Security Scan') {
            when { expression { DEVSEC.plan.iac.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'iac') { buildSecure(DEVSEC.config + [scans: ['iac'], deferGate: true]) }
                }
            }
        }

        // Trivy image scan. optional imageScan.failOnSeverity gate.
        stage('Container Image Scan') {
            when { expression { DEVSEC.plan.imageScan.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'imageScan') {
                        if (DEVSEC.config.runMode == 'IMAGE_SCAN_ONLY') {
                            DEVSEC.receipt = resolveExistingImage(DEVSEC.config)
                            DEVSEC.config.build = DEVSEC.config.build + [platforms: DEVSEC.receipt.platforms.collect { it.platform }]
                        }
                        buildSecure(DEVSEC.config + [scans: ['imageScan'], imageReceipt: DEVSEC.receipt, deferGate: true])
                    }
                }
            }
        }

        stage('Security Policy Gate') {
            when { expression { DEVSEC.plan.iac.run || DEVSEC.plan.gitleaks.run || DEVSEC.plan.imageScan.run || DEVSEC.plan.sbom.run } }
            steps {
                script { devSecStage(LEDGER, 'gate') { devSecGate(DEVSEC.config, DEVSEC.plan) } }
            }
        }

        // Push to dockerRegistry; returns the digest that is signed later.
        // Off by default (push.enabled: false). CUSTOMIZE: push.enabled, push.registryCredentialId.
        stage('Push Image') {
            when { expression { DEVSEC.plan.push.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'push') {
                        Map pushed = pushImage(DEVSEC.config + [imageReceipt: DEVSEC.receipt])
                        DEVSEC.digestRef = pushed.digestRef
                        return pushed
                    }
                }
            }
        }

        // Cosign sign + verify. runs only after 'Push Image', signs the pushed digest.
        // CUSTOMIZE: sign.keyCredentialId / sign.publicKeyCredentialId (Secret file credentials),
        // sign.passwordCredentialId (default 'cosign-password', as before).
        stage('Sign & Verify Container') {
            when { expression { DEVSEC.plan.sign.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'sign') {
                        Map signCfg = DEVSEC.config + [imageDigestRef: DEVSEC.digestRef ?: '', imageReceipt: DEVSEC.receipt, deferGate: true, gateVerified: devSecStage.statusOf(LEDGER, 'gate') == 'SUCCESS']
                        if (signCfg.gateVerified != true) { error('Signing requires a completed current-run gate') }
                        List<String> evidence = devSecGate.evidenceFiles(signCfg, DEVSEC.plan)
                        if (!evidence || evidence.any { !fileExists(it) }) { error('Signing evidence missing; no signing performed') }
                        // The approved trust model is reviewed source on trusted agents. Re-evaluate the saved evidence,
                        // not just a stage status. A stash is transport, not proof against a malicious producer.
                        Map expectedEvidence = [:]
                        for (String name in evidence) { expectedEvidence[name] = sha256(file: name) }
                        signCfg = signCfg + [gateEvidence: expectedEvidence]
                        if (!signCfg.sign.agentLabel) {
                            devSecGate(signCfg, DEVSEC.plan)
                            return signAndVerify(signCfg)
                        }
                        if (signCfg.sign.agentLabel == env.NODE_NAME || signCfg.sign.agentLabel in (env.NODE_LABELS ?: '').tokenize(' ')) {
                            error('Signer label matches the occupied build agent; use a distinct agent or leave label empty for reviewed-source mode')
                        }
                        stash name:'devsec-gate-evidence', includes:evidence.join(','), useDefaultExcludes:false
                        Map result = [:]
                        // Only trusted pipeline data crosses this boundary; no source checkout or app scripts on signer.
                        node(signCfg.sign.agentLabel) {
                            if (fileExists('.devsec-unfinalized')) { error('DEVSEC-WORKSPACE: signer has unfinalized evidence; administrator recovery required') }
                            deleteDir()
                            writeFile file: '.devsec-unfinalized', text: "${env.BUILD_TAG ?: 'unknown build'}\n"
                            try {
                                unstash 'devsec-gate-evidence'
                                devSecGate(signCfg, DEVSEC.plan)
                                result = signAndVerify(signCfg + [hostWorkspace: '', jenkinsHomeHostPath: ''])
                                List<String> outputs = com.abluva.EvidenceReports.stageReports(signCfg).sign
                                devSecStage.archiveRequired(outputs)
                                stash name: 'devsec-signed-evidence', includes: outputs.join(',')
                            } catch (Exception failure) {
                                echo 'DEVSEC-WORKSPACE: signer evidence retained after failure; review before clearing'
                                throw failure
                            }
                            deleteDir()
                        }
                        unstash 'devsec-signed-evidence'
                        return result
                    }
                }
            }
        }

        // INTERNAL_TEST only. Production deployment is an independent protected consumer.
        stage('Deploy') {
            when { expression { DEVSEC.plan.deploy.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'deploy') {
                        if (DEVSEC.config.runMode != 'INTERNAL_TEST') { error('External deployment uses protected lifecycle/deployment.py, not application scripts') }
                        String deployRef = DEVSEC.receipt.localId
                        if (!deployRef || !DEVSEC.config.deploy.script) { error('Local deployment requires immutable local image ID and approved script') }
                        withEnv(["IMAGE_NAME=${deployRef}", "IMAGE_DIGEST_REF=${deployRef}"]) {
                            dir('source') { sh(label: 'Local test deployment', script: "bash '${DEVSEC.config.deploy.script}'") }
                        }
                        return [status: 'SUCCESS', detail: "ran ${DEVSEC.config.deploy.script}".toString()]
                    }
                }
            }
        }

        // OWASP ZAP baseline. guarded by dast.enabled / ENABLE_DAST and dast.targetUrl;
        // also writes zap-scan-report.xml, which is the file DefectDojo can import.
        stage('DAST Scan') {
            when { expression { DEVSEC.plan.dast.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'dast') { dastScan(DEVSEC.config) }
                }
            }
        }

        // DefectDojo import. URL, engagement and token credential are configurable,
        // Explicit rate-limit rejection may be retried; ambiguous POSTs stop. Upload errors follow policy.
        // CUSTOMIZE: defectDojo.url, defectDojo.engagementId, defectDojo.tokenCredentialId.
        stage('Push Results to DefectDojo') {
            when { expression { DEVSEC.plan.defectDojo.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'defectDojo') { defectDojoImport(DEVSEC.config + [plan: DEVSEC.plan, successfulStages: devSecStage.successfulStages(LEDGER)]) }
                }
            }
        }

        // Archive successful current-run evidence (fingerprinted).
        stage('Archive Reports') {
            when { expression { DEVSEC.plan.archive.run } }
            steps {
                script {
                    devSecStage(LEDGER, 'archive') {
                        // Only expected successful current-run evidence is eligible.
                        List<String> reports = devSecStage.archiveReports(LEDGER, DEVSEC.config + [imageReceipt: DEVSEC.receipt])
                        devSecStage.archiveRequired(reports)
                        return [status: 'SUCCESS', detail: reports.join(', ')]
                    }
                }
            }
        }
    }

    // Stage summary on every build, and reports are kept even when an earlier stage failed.
    post {
        // One notification for the stage whose failure ended the build (retries are inside
        // a stage, so intermediate attempts never notify). notifier.target selects local | github | none.
        failure {
            script {
                if (WORKSPACE_OWNED && !params.PLAN_ONLY) { notifyFailure(DEVSEC.config ?: null, devSecStage.finalFailure(LEDGER)) }
            }
        }
        unsuccessful {
            script {
                if (WORKSPACE_OWNED && DEVSEC.plan?.defectDojo?.run && !devSecStage.ranStages(LEDGER).contains('defectDojo') && currentBuild.currentResult != 'ABORTED') {
                    // Preserve scan findings even when the gate or deployment failed. Do not hide original failure.
                    try {
                        devSecStage(LEDGER, 'defectDojo') { defectDojoImport(DEVSEC.config + [plan: DEVSEC.plan, successfulStages: devSecStage.successfulStages(LEDGER)]) }
                    } catch (Exception ignored) { echo '[dev-sec] post-failure evidence import failed; original result preserved' }
                }
            }
        }
        cleanup {
            script {
                if (WORKSPACE_OWNED) {
                    // Finalize after all other post conditions, including failed-run ingestion.
                    // Any archive exception prevents deletion; the next run refuses the marker.
                    if (DEVSEC.config && !params.PLAN_ONLY && DEVSEC.config.archive.enabled && devSecStage.statusOf(LEDGER, 'archive') != 'SUCCESS') {
                        devSecStage(LEDGER, 'archive') {
                            List<String> reports = devSecStage.archiveReports(LEDGER, DEVSEC.config + [imageReceipt: DEVSEC.receipt])
                            devSecStage.archiveRequired(reports)
                            return [status: 'SUCCESS', detail: reports.join(', ')]
                        }
                    }
                    String notification = DEVSEC.config?.notifier?.localLog ?: 'notifications.log'
                    if (fileExists(notification)) { devSecStage.archiveRequired([notification]) }
                    devSecStage.summary(LEDGER, DEVSEC.plan ?: [:])
                    devSecStage.archiveRequired(['pipeline-summary.txt', 'pipeline-summary.json'])
                    if (DEVSEC.config && !DEVSEC.config.archive.enabled) { echo '[dev-sec] Report archiving explicitly disabled; only summary and independently archived artifacts retained' }
                    deleteDir()
                }
            }
        }
    }
}
