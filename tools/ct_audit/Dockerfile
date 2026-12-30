FROM binsec/binsec@sha256:09b9e4387d108777ded752dbb6ba3887dff2126656563c03db8c464e55bcd819
USER root
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    gcc libc6-dev libc6-dbg valgrind python3 && rm -rf /var/lib/apt/lists/*
