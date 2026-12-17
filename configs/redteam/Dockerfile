# Red team CLI for the purple-team lab. Tools are installed at build time because
# the container runs on dmz_net, which is internal (no route to the Internet or to other networks).
FROM alpine:3.20
RUN apk add --no-cache curl openssh-client nmap sshpass
CMD ["tail", "-f", "/dev/null"]
