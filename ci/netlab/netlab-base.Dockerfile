# The netlab sibling container with everything ci/netlab/netlab-deps.sh installs already in it, so a netlab shard
# starts in seconds instead of spending 4-6 minutes on apt + Playwright every time (the hash of this file and of
# netlab-deps.sh is the image tag; ci/netlab/netlab-image.sh builds and pushes it when the tag is missing).
FROM catthehacker/ubuntu:act-26.04
COPY netlab-deps.sh /tmp/netlab-deps.sh
RUN bash /tmp/netlab-deps.sh && rm -f /tmp/netlab-deps.sh
