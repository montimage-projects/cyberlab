#!/usr/bin/env python3
"""RTSP server for the rtp-video-injection lab.

GStreamer's videotestsrc generates the video locally: no camera footage, real
video file or personal data enters the lab. The RTP payloader pins SSRC,
starting sequence number and timestamp offset so the expectations can tell the
legitimate stream from the attacker's discontinuity.
"""
import gi

gi.require_version("Gst", "1.0")
gi.require_version("GstRtspServer", "1.0")
from gi.repository import GLib, Gst, GstRtspServer

SSRC = 322420958  # 0x1337c0de
SEQNUM_OFFSET = 1000
TIMESTAMP_OFFSET = 0
PIPELINE = (
    "( videotestsrc is-live=true pattern=ball ! "
    "video/x-raw,width=320,height=240,framerate=25/1 ! videoconvert ! "
    "x264enc tune=zerolatency speed-preset=ultrafast key-int-max=50 bitrate=256 ! "
    "rtph264pay name=pay0 pt=96 config-interval=1 "
    f"ssrc={SSRC} seqnum-offset={SEQNUM_OFFSET} timestamp-offset={TIMESTAMP_OFFSET} )"
)


def main():
    Gst.init(None)
    server = GstRtspServer.RTSPServer()
    server.props.service = "8554"
    factory = GstRtspServer.RTSPMediaFactory()
    factory.set_launch(PIPELINE)
    factory.set_shared(True)
    server.get_mount_points().add_factory("/cam", factory)
    server.attach(None)
    print("rtsp server listening on 8554 (generated videotestsrc pattern)", flush=True)
    GLib.MainLoop().run()


if __name__ == "__main__":
    main()
