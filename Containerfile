FROM ubuntu:noble

RUN apt-get update && apt-get install -y \
    bc \
    bison \
    flex \
    gcc \
    libelf-dev \
    libssl-dev \
    make \
    xz-utils \
&&  apt-get clean \
&&  rm -rf /var/lib/apt/lists/*
