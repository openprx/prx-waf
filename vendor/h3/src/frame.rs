use std::task::{Context, Poll};

use bytes::Buf;

#[cfg(feature = "tracing")]
use tracing::trace;

use crate::error::Code;
use crate::proto::frame::SettingsError;
use crate::proto::push::InvalidPushId;
use crate::quic::{InvalidStreamId, StreamErrorIncoming};
use crate::stream::{BufRecvStream, WriteBuf};
use crate::{
    buf::BufList,
    proto::{
        frame::{self, Frame, PayloadLen},
        stream::StreamId,
    },
    quic::{BidiStream, RecvStream, SendStream},
};

/// Decodes Frames from the underlying QUIC stream
pub struct FrameStream<S, B> {
    pub stream: BufRecvStream<S, B>,
    // Already read data from the stream
    decoder: FrameDecoder,
    remaining_data: usize,
}

/// The ceiling [`FrameStream::new`] puts on the payload of a frame that must be
/// held whole to be parsed (vendored patch; upstream's value). The server's
/// request, control and push streams use [`max_buffered_frame`] instead.
pub const DEFAULT_MAX_BUFFERED_FRAME: u64 = 1024 * 1024;

/// The payload ceiling for held frames under a `max_field_section_size`
/// (vendored patch): the limit plus the 2-byte QPACK field section prefix
/// (Required Insert Count and Base, one byte each while the dynamic table is
/// off). A field line never encodes longer than RFC 9114 section 4.2.2
/// counts it, unless its strings are Huffman-coded into more bytes than they
/// decode to, so a HEADERS frame over this cannot carry a section under the
/// limit from any encoder that picks the shorter form.
pub fn max_buffered_frame(max_field_section_size: u64) -> u64 {
    max_field_section_size.saturating_add(2)
}

impl<S, B> FrameStream<S, B> {
    pub fn new(stream: BufRecvStream<S, B>) -> Self {
        Self::new_with_max_buffered_frame(stream, DEFAULT_MAX_BUFFERED_FRAME)
    }

    /// Like [`FrameStream::new`], with `max_buffered` as the payload ceiling of
    /// a frame that must be held whole to be parsed (vendored patch). A held
    /// frame that declares more is refused from its header with
    /// [`FrameStreamError::PayloadTooLarge`].
    pub fn new_with_max_buffered_frame(stream: BufRecvStream<S, B>, max_buffered: u64) -> Self {
        Self {
            stream,
            decoder: FrameDecoder::new(max_buffered),
            remaining_data: 0,
        }
    }

    /// Unwraps the Framed streamer and returns the underlying stream **without** data loss for
    /// partially received/read frames.
    pub fn into_inner(self) -> BufRecvStream<S, B> {
        self.stream
    }
}

impl<S, B> FrameStream<S, B>
where
    S: RecvStream,
{
    /// Polls the stream for the next frame header
    ///
    /// When a frame header is received use `poll_data` to retrieve the frame's data.
    pub fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Frame<PayloadLen>>, FrameStreamError>> {
        assert!(
            self.remaining_data == 0,
            "There is still data to read, please call poll_data() until it returns None."
        );

        loop {
            // The frames already buffered are decoded before anything more is
            // read, so the stream holds at most one incomplete frame plus the
            // chunk read next (vendored patch; 0.0.8 read a chunk for every
            // frame it returned).
            match self.decoder.decode(self.stream.buf_mut())? {
                Some(Frame::Data(PayloadLen(len))) => {
                    self.remaining_data = len;
                    return Poll::Ready(Ok(Some(Frame::Data(PayloadLen(len)))));
                }
                frame @ Some(Frame::WebTransportStream(_)) => {
                    self.remaining_data = usize::MAX;
                    return Poll::Ready(Ok(frame));
                }
                Some(frame) => return Poll::Ready(Ok(Some(frame))),
                None => (),
            }

            match self.try_recv(cx)? {
                // Received a chunk but frame is incomplete, poll until we get `Pending`.
                Poll::Ready(false) => continue,
                Poll::Pending => return Poll::Pending,
                Poll::Ready(true) => {
                    return if self.stream.buf_mut().has_remaining() || self.decoder.is_incomplete()
                    {
                        // Reached the end of receive stream, but there is still some data,
                        // or an ignored frame's payload is still owed:
                        // The frame is incomplete.
                        Poll::Ready(Err(FrameStreamError::UnexpectedEnd))
                    } else {
                        Poll::Ready(Ok(None))
                    };
                }
            }
        }
    }

    /// Retrieves the next piece of data in an incoming data packet or webtransport stream
    ///
    ///
    /// WebTransport bidirectional payload has no finite length and is processed until the end of the stream.
    pub fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<impl Buf>, FrameStreamError>> {
        if self.remaining_data == 0 {
            return Poll::Ready(Ok(None));
        };

        // Only an empty buffer is refilled, so a run of small DATA frames
        // does not read a chunk for each (vendored patch).
        let end = if self.stream.buf().has_remaining() {
            self.stream.is_eos()
        } else {
            match self.try_recv(cx) {
                Poll::Ready(Ok(end)) => end,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => false,
            }
        };
        let data = self.stream.buf_mut().take_chunk(self.remaining_data);

        match (data, end) {
            // A WebTransport stream's payload runs to the end of the stream.
            (None, true) if self.remaining_data == usize::MAX => Poll::Ready(Ok(None)),
            // The stream ended inside a DATA frame (RFC 9114 section 7.1).
            // 0.0.8 caught this only when the frame's last bytes were still
            // buffered as the end was read; with reads only into an empty
            // buffer, the end is always read here (vendored patch).
            (None, true) => Poll::Ready(Err(FrameStreamError::UnexpectedEnd)),
            (None, false) => Poll::Pending,
            (Some(d), true)
                if d.remaining() < self.remaining_data
                    && !self.stream.buf_mut().has_remaining() =>
            {
                Poll::Ready(Err(FrameStreamError::UnexpectedEnd))
            }
            (Some(d), _) => {
                self.remaining_data -= d.remaining();
                Poll::Ready(Ok(Some(d)))
            }
        }
    }

    /// Stops the underlying stream with the provided error code
    pub(crate) fn stop_sending(&mut self, error_code: Code) {
        self.stream.stop_sending(error_code.into());
    }

    pub(crate) fn has_data(&self) -> bool {
        self.remaining_data != 0
    }

    pub(crate) fn is_eos(&self) -> bool {
        self.stream.is_eos() && !self.stream.buf().has_remaining()
    }

    fn try_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<bool, FrameStreamError>> {
        if self.stream.is_eos() {
            return Poll::Ready(Ok(true));
        }
        #[cfg(feature = "held-bytes-probe")]
        let held = self.stream.buf().remaining();
        match self.stream.poll_read(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(FrameStreamError::Quic(e))),
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(eos)) => {
                #[cfg(feature = "held-bytes-probe")]
                crate::held_bytes_probe::record(held, self.stream.buf().remaining());
                Poll::Ready(Ok(eos))
            }
        }
    }

    pub fn id(&self) -> StreamId {
        self.stream.recv_id()
    }
}

impl<T, B> SendStream<B> for FrameStream<T, B>
where
    T: SendStream<B>,
    B: Buf,
{
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.stream.poll_ready(cx)
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.stream.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.stream.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.stream.reset(reset_code)
    }

    fn send_id(&self) -> StreamId {
        self.stream.send_id()
    }
}

impl<S, B> FrameStream<S, B>
where
    S: BidiStream<B>,
    B: Buf,
{
    pub(crate) fn split(self) -> (FrameStream<S::SendStream, B>, FrameStream<S::RecvStream, B>) {
        let (send, recv) = self.stream.split();
        (
            FrameStream {
                stream: send,
                decoder: FrameDecoder::default(),
                remaining_data: 0,
            },
            FrameStream {
                stream: recv,
                decoder: self.decoder,
                remaining_data: self.remaining_data,
            },
        )
    }
}

pub struct FrameDecoder {
    expected: Option<usize>,
    // Payload bytes of an ignored or refused frame still to be discarded as
    // they arrive (vendored patch).
    skipping: u64,
    // Payload ceiling of a frame that must be held whole (vendored patch).
    max_buffered: u64,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_BUFFERED_FRAME)
    }
}

impl FrameDecoder {
    fn new(max_buffered: u64) -> Self {
        Self {
            expected: None,
            skipping: 0,
            max_buffered,
        }
    }

    /// Whether a frame's payload is still owed: the end of the stream now
    /// truncates it (vendored patch).
    fn is_incomplete(&self) -> bool {
        self.skipping > 0
    }

    /// Discards up to `self.skipping` buffered bytes; returns whether the
    /// whole payload has been discarded (vendored patch).
    fn skip<B: Buf>(&mut self, src: &mut BufList<B>) -> bool {
        let n = usize::try_from(self.skipping)
            .map_or(src.remaining(), |owed| owed.min(src.remaining()));
        src.advance(n);
        self.skipping = self.skipping.saturating_sub(n as u64);
        self.skipping == 0
    }

    fn decode<B: Buf>(
        &mut self,
        src: &mut BufList<B>,
    ) -> Result<Option<Frame<PayloadLen>>, FrameStreamError> {
        // Decode in a loop since we ignore unknown frames, and there may be
        // other frames already in our BufList.
        loop {
            if !self.skip(src) {
                return Ok(None);
            }

            if !src.has_remaining() {
                return Ok(None);
            }

            if let Some(min) = self.expected {
                if src.remaining() < min {
                    return Ok(None);
                }
            }

            let (pos, decoded) = {
                let mut cur = src.cursor();
                let decoded = Frame::decode(&mut cur, self.max_buffered);
                (cur.position(), decoded)
            };

            match decoded {
                Err(frame::FrameError::SkipUnknown { ty: _ty, len }) => {
                    //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.8
                    //# Endpoints MUST
                    //# NOT consider these frames to have any meaning upon receipt.
                    #[cfg(feature = "tracing")]
                    trace!("ignore unknown frame type {:#x}", _ty);

                    // Only the header is consumed; the payload is discarded
                    // as it arrives instead of being held until complete.
                    src.advance(pos);
                    self.expected = None;
                    self.skipping = len;
                    continue;
                }
                Err(frame::FrameError::TooLarge { ty, len, limit }) => {
                    // Refused from the header. What is buffered of it is
                    // released now, and the rest is discarded if the stream
                    // is read again, so nothing of it is ever held or parsed.
                    src.advance(pos);
                    self.expected = None;
                    self.skipping = len;
                    let _ = self.skip(src);
                    return Err(FrameStreamError::PayloadTooLarge {
                        frame_type: ty,
                        actual_size: len,
                        max_size: limit,
                    });
                }
                Err(frame::FrameError::Incomplete(min)) => {
                    self.expected = Some(min);
                    return Ok(None);
                }
                Ok(frame) => {
                    src.advance(pos);
                    self.expected = None;
                    return Ok(Some(frame));
                }
                // -------------- Map the error Values --------------
                Err(frame::FrameError::InvalidStreamId(e)) => {
                    return Err(FrameStreamError::Proto(
                        FrameProtocolError::InvalidStreamId(e),
                    ));
                }
                Err(frame::FrameError::InvalidPushId(e)) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::InvalidPushId(
                        e,
                    )));
                }
                Err(frame::FrameError::Settings(e)) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::Settings(e)));
                }
                Err(frame::FrameError::UnsupportedFrame(ty)) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::ForbiddenFrame(
                        ty,
                    )));
                }
                Err(frame::FrameError::InvalidFrameValue) => {
                    return Err(FrameStreamError::Proto(
                        FrameProtocolError::InvalidFrameValue,
                    ));
                }
                Err(frame::FrameError::Malformed) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::Malformed));
                }
            }
        }
    }
}

#[derive(Debug)]
/// Errors that can occur while decoding frames
pub enum FrameStreamError {
    Proto(FrameProtocolError),
    Quic(StreamErrorIncoming),
    UnexpectedEnd,
    /// A frame that must be held whole to be parsed declared a payload over
    /// the stream's ceiling; refused from its header (vendored patch).
    PayloadTooLarge {
        /// The frame type
        frame_type: u64,
        /// The declared payload length
        actual_size: u64,
        /// The ceiling it exceeds
        max_size: u64,
    },
}

#[derive(Debug, PartialEq)]
/// Protocol specific errors that can occur while decoding frames in a stream
pub enum FrameProtocolError {
    Malformed,
    ForbiddenFrame(u64), // Known (http2) frames that should generate an error
    InvalidFrameValue,
    Settings(SettingsError),
    InvalidStreamId(InvalidStreamId),
    InvalidPushId(InvalidPushId),
}

#[cfg(test)]
mod tests {
    use super::*;

    use assert_matches::assert_matches;
    use bytes::{BufMut, Bytes, BytesMut};
    use futures_util::future::poll_fn;
    use std::collections::VecDeque;

    use crate::proto::{coding::Encode, frame::FrameType, varint::VarInt};

    // Decoder

    #[test]
    fn one_frame() {
        let mut buf = BytesMut::with_capacity(16);
        Frame::headers(&b"salut"[..]).encode_with_payload(&mut buf);
        let mut buf = BufList::from(buf);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decoder.decode(&mut buf), Ok(Some(Frame::Headers(_))));
    }

    #[test]
    fn incomplete_frame() {
        let frame = Frame::headers(&b"salut"[..]);

        let mut buf = BytesMut::with_capacity(16);
        frame.encode(&mut buf);
        buf.truncate(buf.len() - 1);
        let mut buf = BufList::from(buf);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decoder.decode(&mut buf), Ok(None));
    }

    #[test]
    fn header_spread_multiple_buf() {
        let mut buf = BytesMut::with_capacity(16);
        Frame::headers(&b"salut"[..]).encode_with_payload(&mut buf);
        let mut buf_list = BufList::new();
        // Cut buffer between type and length
        buf_list.push(&buf[..1]);
        buf_list.push(&buf[1..]);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decoder.decode(&mut buf_list), Ok(Some(Frame::Headers(_))));
    }

    #[test]
    fn varint_spread_multiple_buf() {
        let mut buf = BytesMut::with_capacity(16);
        Frame::headers("salut".repeat(1024)).encode_with_payload(&mut buf);

        let mut buf_list = BufList::new();
        // Cut buffer in the middle of length's varint
        buf_list.push(&buf[..2]);
        buf_list.push(&buf[2..]);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decoder.decode(&mut buf_list), Ok(Some(Frame::Headers(_))));
    }

    #[test]
    fn two_frames_then_incomplete() {
        let mut buf = BytesMut::with_capacity(64);
        Frame::headers(&b"header"[..]).encode_with_payload(&mut buf);
        Frame::Data(&b"body"[..]).encode_with_payload(&mut buf);
        Frame::headers(&b"trailer"[..]).encode_with_payload(&mut buf);

        buf.truncate(buf.len() - 1);
        let mut buf = BufList::from(buf);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decoder.decode(&mut buf), Ok(Some(Frame::Headers(_))));
        assert_matches!(
            decoder.decode(&mut buf),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_matches!(decoder.decode(&mut buf), Ok(None));
    }

    // FrameStream

    macro_rules! assert_poll_matches {
        ($poll_fn:expr, $match:pat) => {
            assert_matches!(
                poll_fn($poll_fn).await,
                $match
            );
        };
        ($poll_fn:expr, $match:pat if $cond:expr ) => {
            assert_matches!(
                poll_fn($poll_fn).await,
                $match if $cond
            );
        }
    }

    #[tokio::test]
    async fn poll_full_request() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        Frame::headers(&b"header"[..]).encode_with_payload(&mut buf);
        Frame::Data(&b"body"[..]).encode_with_payload(&mut buf);
        Frame::headers(&b"trailer"[..]).encode_with_payload(&mut buf);
        recv.chunk(buf.freeze());

        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(|cx| stream.poll_next(cx), Ok(Some(Frame::Headers(_))));
        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if b.remaining() == 4
        );
        assert_poll_matches!(|cx| stream.poll_next(cx), Ok(Some(Frame::Headers(_))));
    }

    #[tokio::test]
    async fn poll_next_incomplete_frame() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        Frame::headers(&b"header"[..]).encode_with_payload(&mut buf);
        let mut buf = buf.freeze();
        recv.chunk(buf.split_to(buf.len() - 1));
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Err(FrameStreamError::UnexpectedEnd)
        );
    }

    #[tokio::test]
    #[should_panic(
        expected = "There is still data to read, please call poll_data() until it returns None"
    )]
    async fn poll_next_reamining_data() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        FrameType::DATA.encode(&mut buf);
        VarInt::from(4u32).encode(&mut buf);
        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );

        // There is still data to consume, poll_next should panic
        let _ = poll_fn(|cx| stream.poll_next(cx)).await;
    }

    #[tokio::test]
    async fn poll_data_split() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        // Body is split into two bufs
        Frame::Data(Bytes::from("body")).encode_with_payload(&mut buf);

        let mut buf = buf.freeze();
        recv.chunk(buf.split_to(buf.len() - 2));
        recv.chunk(buf);
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        // We get the total size of data about to be received
        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );

        // Then we get parts of body, chunked as they arrived
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if b.remaining() == 2
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if b.remaining() == 2
        );
    }

    #[tokio::test]
    async fn poll_data_unexpected_end() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        // Truncated body
        FrameType::DATA.encode(&mut buf);
        VarInt::from(4u32).encode(&mut buf);
        buf.put_slice(&b"b"[..]);
        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        // Vendored patch: what is buffered is handed out before the stream is
        // read again, so the end is found on the next call.
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"b"
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Err(FrameStreamError::UnexpectedEnd)
        );
    }

    #[tokio::test]
    async fn poll_data_ignores_unknown_frames() {
        use crate::proto::varint::BufMutExt as _;

        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        // grease a lil
        crate::proto::frame::FrameType::grease().encode(&mut buf);
        buf.write_var(0);

        // grease with some data
        crate::proto::frame::FrameType::grease().encode(&mut buf);
        buf.write_var(6);
        buf.put_slice(b"grease");

        // Body
        Frame::Data(Bytes::from("body")).encode_with_payload(&mut buf);

        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"body"
        );
    }

    #[tokio::test]
    async fn poll_data_eos_but_buffered_data() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        FrameType::DATA.encode(&mut buf);
        VarInt::from(4u32).encode(&mut buf);
        buf.put_slice(&b"bo"[..]);
        recv.chunk(buf.clone().freeze());

        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );

        buf.truncate(0);
        buf.put_slice(&b"dy"[..]);
        stream.stream.buf_mut().push_bytes(&mut buf.freeze());

        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"bo"
        );

        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"dy"
        );
    }

    // ── Vendored patch: unknown frames discarded as they arrive, held frames
    // refused from their header ─────────────────────────────────────────────

    fn frame_header(ty: u64, len: u64) -> BytesMut {
        use crate::proto::varint::BufMutExt as _;
        let mut buf = BytesMut::new();
        buf.write_var(ty);
        buf.write_var(len);
        buf
    }

    #[test]
    fn skips_unknown_payload_incrementally_then_decodes_next_frame() {
        let mut decoder = FrameDecoder::default();
        let mut list = BufList::<Bytes>::new();

        let mut first = frame_header(0x21, 10);
        first.put_slice(b"abc");
        list.push_bytes(&mut first.freeze());
        assert_matches!(decoder.decode(&mut list), Ok(None));
        assert_eq!(list.remaining(), 0, "the payload is not held");
        assert!(decoder.is_incomplete());

        list.push_bytes(&mut Bytes::from_static(b"defg"));
        assert_matches!(decoder.decode(&mut list), Ok(None));
        assert_eq!(list.remaining(), 0, "the payload is not held");

        // The tail and the next frame share one chunk.
        let mut last = BytesMut::from(&b"hij"[..]);
        Frame::headers(&b"salut"[..]).encode_with_payload(&mut last);
        list.push_bytes(&mut last.freeze());
        assert_matches!(decoder.decode(&mut list), Ok(Some(Frame::Headers(h))) if &h[..] == b"salut");
        assert!(!decoder.is_incomplete());
        assert_eq!(list.remaining(), 0);
    }

    #[test]
    fn an_enormous_unknown_frame_costs_nothing_to_ignore() {
        const CHUNK: usize = 1 << 20;
        let declared: u64 = 4 << 30;
        let zeros = Bytes::from(vec![0u8; CHUNK]);
        let mut decoder = FrameDecoder::new(1024);
        let mut list = BufList::<Bytes>::new();

        list.push_bytes(&mut frame_header(0x21 + 0x1f * 7, declared).freeze());
        assert_matches!(decoder.decode(&mut list), Ok(None));
        let mut sent: u64 = 0;
        while sent + (CHUNK as u64) < declared {
            list.push_bytes(&mut zeros.clone());
            sent += CHUNK as u64;
            assert_matches!(decoder.decode(&mut list), Ok(None));
            assert_eq!(list.remaining(), 0, "after {} bytes", sent);
        }

        // The tail and the next frame share one chunk.
        let tail = usize::try_from(declared - sent).unwrap_or(CHUNK);
        let mut last = BytesMut::from(&zeros[..tail]);
        Frame::headers(&b"next"[..]).encode_with_payload(&mut last);
        list.push_bytes(&mut last.freeze());
        assert_matches!(decoder.decode(&mut list), Ok(Some(Frame::Headers(h))) if &h[..] == b"next");
        assert_eq!(list.remaining(), 0);
    }

    #[test]
    fn a_held_frame_over_the_ceiling_is_refused_and_released() {
        let mut decoder = FrameDecoder::new(100);
        let mut list = BufList::<Bytes>::new();
        let mut chunk = frame_header(FrameType::HEADERS.value(), 101);
        chunk.put_slice(&[7u8; 10]);
        list.push_bytes(&mut chunk.freeze());
        assert_matches!(
            decoder.decode(&mut list),
            Err(FrameStreamError::PayloadTooLarge {
                frame_type: 1,
                actual_size: 101,
                max_size: 100
            })
        );
        assert_eq!(list.remaining(), 0, "what was buffered of it is released");

        // Read again, the rest of it is discarded, never parsed as frames.
        let mut rest = BytesMut::from(&[7u8; 91][..]);
        Frame::Data(Bytes::from("body")).encode_with_payload(&mut rest);
        list.push_bytes(&mut rest.freeze());
        assert_matches!(
            decoder.decode(&mut list),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
    }

    #[test]
    fn the_default_ceiling_is_one_mebibyte() {
        let mut list = BufList::<Bytes>::new();
        list.push_bytes(
            &mut frame_header(FrameType::SETTINGS.value(), DEFAULT_MAX_BUFFERED_FRAME + 1).freeze(),
        );
        assert_matches!(
            FrameDecoder::default().decode(&mut list),
            Err(FrameStreamError::PayloadTooLarge { frame_type: 4, .. })
        );
        assert_eq!(max_buffered_frame(65_536), 65_538);
        assert_eq!(max_buffered_frame(u64::MAX), u64::MAX);
    }

    #[tokio::test]
    async fn truncated_unknown_frame_is_an_unexpected_end() {
        let mut recv = FakeRecv::default();
        let mut buf = frame_header(0x21, 10);
        buf.put_slice(b"abcd");
        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Err(FrameStreamError::UnexpectedEnd)
        );
    }

    #[tokio::test]
    async fn a_complete_unknown_frame_then_the_end_is_a_clean_end() {
        let mut recv = FakeRecv::default();
        let mut buf = frame_header(0x21, 4);
        buf.put_slice(b"abcd");
        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(|cx| stream.poll_next(cx), Ok(None));
    }

    #[tokio::test]
    async fn oversized_buffered_frame_fails_from_header_alone() {
        let mut recv = FakeRecv::default();
        // A HEADERS frame declaring 64 MiB, of which one small chunk is sent.
        let mut buf = frame_header(FrameType::HEADERS.value(), 64 << 20);
        buf.put_slice(&[0u8; 1000]);
        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> =
            FrameStream::new_with_max_buffered_frame(BufRecvStream::new(recv), 65_538);

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Err(FrameStreamError::PayloadTooLarge {
                frame_type: 1,
                actual_size,
                max_size: 65_538
            }) if actual_size == 64 << 20
        );
        assert!(!stream.stream.buf().has_remaining());
    }

    #[tokio::test]
    async fn unknown_frames_on_a_stream_are_streamed_past() {
        let mut recv = FakeRecv::default();
        let mut buf = frame_header(0x21, 6);
        recv.chunk(buf.split().freeze());
        recv.chunk(Bytes::from_static(b"gre"));
        let mut tail = BytesMut::from(&b"ase"[..]);
        Frame::headers(&b"header"[..]).encode_with_payload(&mut tail);
        recv.chunk(tail.freeze());
        let mut stream: FrameStream<_, ()> =
            FrameStream::new_with_max_buffered_frame(BufRecvStream::new(recv), 0);

        // The unknown frame is not held against the ceiling of 0; the HEADERS
        // frame after it is.
        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Err(FrameStreamError::PayloadTooLarge {
                frame_type: 1,
                actual_size: 6,
                max_size: 0
            })
        );
    }

    // ── Vendored patch: the stream is read only when what is buffered is
    // used up ────────────────────────────────────────────────────────────────

    /// A stream with a chunk ready on every poll, repeating `frame` without
    /// end: a peer that always has more in flight than is read.
    struct EndlessRecv {
        frame: Vec<u8>,
        offset: usize,
        reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl RecvStream for EndlessRecv {
        type Buf = Bytes;

        fn poll_data(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let chunk: Vec<u8> = self
                .frame
                .iter()
                .copied()
                .cycle()
                .skip(self.offset % self.frame.len())
                .take(ENDLESS_CHUNK)
                .collect();
            self.offset += ENDLESS_CHUNK;
            Poll::Ready(Ok(Some(Bytes::from(chunk))))
        }

        fn stop_sending(&mut self, _: u64) {}

        fn recv_id(&self) -> StreamId {
            StreamId(0)
        }
    }

    /// 1,201 bytes, so that frames of 3 bytes straddle the chunk boundaries.
    const ENDLESS_CHUNK: usize = 1201;

    fn endless(frame: &[u8]) -> (EndlessRecv, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let reads = std::sync::Arc::default();
        let recv = EndlessRecv {
            frame: frame.to_vec(),
            offset: 0,
            reads: std::sync::Arc::clone(&reads),
        };
        (recv, reads)
    }

    #[tokio::test]
    async fn small_frames_are_decoded_from_the_buffer_before_reading_more() {
        // MAX_PUSH_ID(0): a 3-byte frame h3 holds whole.
        let (recv, reads) = endless(&[0x0d, 0x01, 0x00]);
        let mut stream: FrameStream<_, ()> =
            FrameStream::new_with_max_buffered_frame(BufRecvStream::new(recv), 65_538);

        for _ in 0..20_000 {
            assert_poll_matches!(|cx| stream.poll_next(cx), Ok(Some(Frame::MaxPushId(_))));
            let held = stream.stream.buf().remaining();
            assert!(held <= ENDLESS_CHUNK + 2, "held {} bytes", held);
        }
        // 60,000 bytes of frames take about 50 reads, not one per frame.
        let reads = reads.load(std::sync::atomic::Ordering::Relaxed);
        assert!(reads <= 60_000 / ENDLESS_CHUNK + 2, "{} reads", reads);
    }

    #[tokio::test]
    async fn small_data_frames_are_taken_from_the_buffer_before_reading_more() {
        // DATA frames of one byte, 3 bytes each.
        let (recv, reads) = endless(&[0x00, 0x01, b'a']);
        let mut stream: FrameStream<_, ()> =
            FrameStream::new_with_max_buffered_frame(BufRecvStream::new(recv), 65_538);

        for _ in 0..20_000 {
            assert_poll_matches!(
                |cx| stream.poll_next(cx),
                Ok(Some(Frame::Data(PayloadLen(1))))
            );
            assert_poll_matches!(
                |cx| to_bytes(stream.poll_data(cx)),
                Ok(Some(b)) if &*b == b"a"
            );
            let held = stream.stream.buf().remaining();
            assert!(held <= ENDLESS_CHUNK + 2, "held {} bytes", held);
        }
        let reads = reads.load(std::sync::atomic::Ordering::Relaxed);
        assert!(reads <= 60_000 / ENDLESS_CHUNK + 2, "{} reads", reads);
    }

    #[tokio::test]
    async fn a_data_frame_cut_short_by_the_end_of_the_stream_is_an_unexpected_end() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);
        FrameType::DATA.encode(&mut buf);
        VarInt::from(4u32).encode(&mut buf);
        recv.chunk(buf.freeze());
        recv.chunk(Bytes::from_static(b"bo"));
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"bo"
        );
        // 0.0.8 answered `Ok(None)` here, as if the frame had ended.
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Err(FrameStreamError::UnexpectedEnd)
        );
    }

    // Helpers

    #[derive(Default)]
    struct FakeRecv {
        chunks: VecDeque<Bytes>,
    }

    impl FakeRecv {
        fn chunk(&mut self, buf: Bytes) -> &mut Self {
            self.chunks.push_back(buf);
            self
        }
    }

    impl RecvStream for FakeRecv {
        type Buf = Bytes;

        fn poll_data(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
            Poll::Ready(Ok(self.chunks.pop_front()))
        }

        fn stop_sending(&mut self, _: u64) {
            unimplemented!()
        }

        fn recv_id(&self) -> StreamId {
            unimplemented!()
        }
    }

    fn to_bytes(
        x: Poll<Result<Option<impl Buf>, FrameStreamError>>,
    ) -> Poll<Result<Option<Bytes>, FrameStreamError>> {
        x.map(|b| b.map(|b| b.map(|mut b| b.copy_to_bytes(b.remaining()))))
    }
}
