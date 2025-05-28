def imageGroup = 'app-image'
def appName = 'snp-sms-gw'
def tag = "dev-0.${BUILD_NUMBER}"

currentBuild.displayName = "dev-0."+currentBuild.number
pipeline {
    agent any
    environment {
        DTRACK_PROJECT_ID='b6ca2e34-1ff8-476f-a0a8-eb789e8bee51'

        DOCKER_IMAGE_NAME = "${imageGroup}/${appName}"

        APPLICATION_PATH='/var/jenkins_home/workspace/snp-sms-gw'
        APPLICATION_IMAGE= "harbor.saigonnewport.dev/${DOCKER_IMAGE_NAME}"

        SBOM_PATH_FILE='/var/jenkins_home/workspace/snp-sms-gw/bom.xml'
        SECURITY_TOOLS_IMAGE='harbor.saigonnewport.dev/attt-tool/security-tools-image'
        OWASP_ZAP_WEEKLY='owasp/zap2docker-weekly'

        HARBOR_CREDENTIAL=credentials('harbor-jenkins')
        HARBOR_BASE_URL='harbor.saigonnewport.dev'
         
        SONAR_KEY = 'SNP-SMS-GW'
        LB = '10.0.65.50'
	}
    
    stages {
        stage('Clone repository') { 
            steps { 
                script{
                checkout scm
                }
            }
        }
        stage("Detect new secrets") {
            agent {
                docker {
                    image "${SECURITY_TOOLS_IMAGE}"
                    args "--volume /etc/passwd:/etc/passwd:ro"
                    reuseNode true
                }
            }

            steps {
                script {
                    def result = sh label: "detect-secrets",
                        script: '''
                            detect-secrets scan . > .secrets.baseline.json
                            detect-secrets audit --report .secrets.baseline.json > detect-secrets-results.json
                        '''
                        returnStatus: true
                }
            }
        }
        
        stage('Generate SBOM '){
            steps{
                // BOM
                sh '''
                cd $APPLICATION_PATH
                npm install @cyclonedx/cyclonedx-npm
                ./node_modules/@cyclonedx/cyclonedx-npm/bin/cyclonedx-npm-cli.js --output-format XML --output-file $SBOM_PATH_FILE
                '''
            }
        }

        stage('DependencyTrack Publisher'){
            steps{
                withCredentials([string(credentialsId: 'DTRACKAPI', variable: 'API_KEY')]) {
                    dependencyTrackPublisher artifact: SBOM_PATH_FILE, projectId: DTRACK_PROJECT_ID, synchronous: true, dependencyTrackApiKey: API_KEY
                }
            }
        }

        stage("Source Code Analysis with Sonarqube") {
            environment {
               SCANNER_HOME = tool 'SonarqubeScanner'
            }
            steps {
                withSonarQubeEnv(credentialsId: 'Sonar_jenkins', installationName: 'SonarqubeServer') {
                    sh '''$SCANNER_HOME/bin/sonar-scanner \
                    -Dsonar.buildString=${BRANCH_NAME}-${BUILD_ID} \
                    -Dsonar.projectKey=${SONAR_KEY} \
                    -Dsonar.projectName=${SONAR_KEY} \
                    -Dsonar.sources=${WORKSPACE} \
                    -Dsonar.java.binaries=target/classes/ \
                    -Dsonar.exclusions=src/test/java/****/*.java \
                    -Dsonar.java.libraries=/var/lib/jenkins/.m2/**/*.jar \
                    -Dsonar.projectVersion=${BUILD_ID}'''
                }    
            }
        }

        stage("Build Docker Image (No testing)") {
            steps {
                script {
                    sh """ pwd && docker build -t $APPLICATION_IMAGE:$tag ."""
                }
            }
        }

   
        stage('Trivy Scan') {
            steps {
                script {
                    sh """trivy image --format template --template \"@/usr/local/bin/html.tpl\" --output trivy_report.html $APPLICATION_IMAGE:$tag """
                    
                }
                
            }
        }

         stage("Push to Harbor registry") {
             steps {
                 script {
                     // Dòng 130 chứa lỗi từ ngày 3/2/2023
                     //sh "docker tag $APPLICATION_IMAGE $APPLICATION_IMAGE:$tag"
                     // By specifying only the image name, all tags will automatically be pushed
                     sh('echo $HARBOR_CREDENTIAL_PSW | docker login $HARBOR_BASE_URL -u $HARBOR_CREDENTIAL_USR --password-stdin')
                     sh "docker push $APPLICATION_IMAGE:$tag"
                     sh "docker logout harbor.saigonnewport.dev"
                     sh "docker image prune -f"
                     
                 }
             }
         } 
        //sed 's/\\<arc\\>/${tag}/g' snp-sms-gw.deploy.yaml
        stage('Deploy to Kubernetes test'){
	        steps{
	                sshagent(credentials: ['ssh-k8s']) {
                         sh '''                            
                             scp -o StrictHostKeyChecking=no  snp-sms-gw.config.yaml snp-sms-gw.deploy.yaml sysadmin@10.0.65.21:/home/sysadmin/                           
                             $REMOTE_MASTER_NODE kubectl apply -f snp-sms-gw.config.yaml 
                             $REMOTE_MASTER_NODE kubectl apply -f snp-sms-gw.deploy.yaml
                             $REMOTE_MASTER_NODE kubectl get pods
                         '''
	                
	                 }
	             }
	    }

        // Dùng curl để kiểm tra hoạt động của Web Server trước, nếu không curl được, result == 2
        // Tạm thời có 2 TH curl không được:
            // 1. Chưa cấu hình môi trường để Jenkins kết nối được với Web Server
            // 2. Web Server không ổn định, lúc curl được lúc không
        stage("Nikto Scan") {
            agent {
                docker {
                   image "${SECURITY_TOOLS_IMAGE}"
                   args "--volume /etc/passwd:/etc/passwd:ro"
                   reuseNode true
                }
            }
            steps {
                script {
                    def result = sh label: "nikto", returnStatus: true,
                        script: """\
                            sleep 20
                            curl -X GET  'http://10.0.65.22:31111/sms/ping' -H 'X-Api-Key: 1ab2c3d4e5f61ab2c3d4e5f6' \
                                --retry 10 \
                                --retry-delay 5 || exit 2
                            nikto.pl -ask no \
                                -nointeractive \
                                -output nikto_report.html \
                                -Plugins '@@ALL;-sitefiles' \
                                -timeout 5 \
                                -host http://10.0.65.22:31111/ > nikto.pl-results.txt
                        """
                    if (result > 1){
                        error("Can not curl to Web Server")
                    } 
                }
            }
        }
        
        stage("OWASP ZAP Scan") {
           agent {
               docker {
                   image "${OWASP_ZAP_WEEKLY}"
                   args " --tty --volume ${WORKSPACE}:/zap/wrk"
                   reuseNode true
               }
           }
           steps {
                script {
                    def result = sh label: "OWASP ZAP", returnStatus: true,
                        script: """\
                            zap-baseline.py \
                            -m 5 \
                            -T 5 \
                            -I \
                            -r zap_report.html \
                            -t "http://10.0.65.22:31111/api/"
                        """
                        // if (result > 0) {
                        //     unstable(message: "OWASP ZAP issue found ")
                        // }
                }
           }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: "detect-secrets-results.json", fingerprint: true
            archiveArtifacts artifacts: "*-results.txt", fingerprint: true
            archiveArtifacts artifacts: "*_report.html", fingerprint: true
            publishHTML (target: [
                allowMissing: false,
                alwaysLinkToLastBuild: false,
                keepAll: true,
                reportDir: '.',
                reportFiles: 'trivy_report.html',
                reportName: 'Trivy Scan',
            ])
            publishHTML([
                allowMissing: false,
                alwaysLinkToLastBuild: false,
                keepAll: true,
                reportDir: '.',
                reportFiles: 'nikto_report.html',
                reportName: 'Nikto.pl scan report',
            ])
            publishHTML ([
                allowMissing: false,
                alwaysLinkToLastBuild: false,
                keepAll: true,
                reportDir: '.',
                reportFiles: 'zap_report.html',
                reportName: 'OWASP ZAP Scan',
            ])
        }
    }

}
