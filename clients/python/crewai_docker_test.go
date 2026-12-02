package python

import "testing"

// TestCrewAIDocker runs frameworks/crewai/docker_crewai_check.py on plimsoll/sandbox-python:
// two calls in a row of the CrewAI code tool (PlimsollCodeTool over CodeExecutor, the code-tool
// path the Agno and LangChain tools share) against a daemon on the docker provider, and the
// second finds none of the files the first wrote (in its working directory, /tmp and /dev/shm)
// and not the background process it started. It covers the tool's calls end to end through a
// real daemon and docker; the docker provider's own run-project tests, in ./sandbox, are
// another level. make docker-suite runs it (DOCKER_PY_TESTS in the Makefile); clients-suite
// excludes it, as it does every check on a real docker session.
func TestCrewAIDocker(t *testing.T) {
	t.Parallel()
	python, url, floor := frameworkDocker(t, "crewai", "plimsoll/sandbox-python:latest")
	frameworkDockerCheck(t, python, url, floor, "frameworks.crewai.docker_crewai_check", 1)
}
