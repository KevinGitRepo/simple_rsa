FROM ubuntu:latest AS build

RUN apt-get update && apt-get install -y \ 
    build-essential \ 
    libgmp-dev \ 
    libssl-dev \ 
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY key.cpp key.h rsa.h oaep.h .

RUN g++ -o key key.cpp -lgmpxx -lgmp -lssl -lcrypto

FROM scratch

COPY --from=build /app/key /key

CMD ["/key"]
