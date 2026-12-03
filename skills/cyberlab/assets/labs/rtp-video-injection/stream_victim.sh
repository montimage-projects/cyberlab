#!/bin/sh
# Victim viewer: play the camera's RTSP stream for a fixed bounded window,
# then keep the service network namespace alive for the shared capture.
set -u

VICTIM_MAC=02:00:00:00:00:10
CAMERA_IP=192.0.2.20
STREAM_SECONDS=16

ip link set dev eth0 address "$VICTIM_MAC"
sleep 3

timeout "$STREAM_SECONDS" gst-launch-1.0 -q \
  rtspsrc location="rtsp://$CAMERA_IP:8554/cam/" protocols=udp latency=0 '!' fakesink || true

sleep 3600
