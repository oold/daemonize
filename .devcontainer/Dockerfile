FROM mcr.microsoft.com/devcontainers/rust:latest@sha256:b7d424781c0e8b5b2897f0c57cb69a15675cc2bbd260be24dce6e0672914830e

# ACL shenanigans are breaking the umask test. Create an unaffected directory.
ENV DAEMONIZE_UMASK_TEST_DIR=/daemonize_umask_test

# We need this user and group for setuid/setgid tests.
RUN useradd daemonize-test
