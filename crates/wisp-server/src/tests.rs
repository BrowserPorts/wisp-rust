use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, oneshot};
use wisp_config::WispServerOptions;

use crate::limits::{idle_expired, idle_limit, Activity, WtStreamCaps};
use crate::serve::UdpReplyTurn;
use crate::stream_bridge::write_all_chunks;

/// Downstream `tokio::io::duplex` side stops accepting after one read until
/// drained; wrap `write_all_chunks` against a real kernel/duplex short-write
/// writer.
#[tokio::test]
async fn coalesced_chunks_survive_short_writes_in_order() {
    let (mut writer, mut reader) = tokio::io::duplex(256);
    let mut expected = Vec::new();
    let mut chunks: Vec<Bytes> = (0u8..20)
        .map(|i| {
            let chunk: Vec<u8> = (0..100).map(|j| i.wrapping_mul(31) ^ j).collect();
            expected.extend_from_slice(&chunk);
            Bytes::from(chunk)
        })
        .collect();
    let read = tokio::spawn(async move {
        let mut got = Vec::new();
        reader.read_to_end(&mut got).await.map(|_| got)
    });
    write_all_chunks(&mut writer, &mut chunks).await.unwrap();
    drop(writer);
    assert_eq!(read.await.unwrap().unwrap(), expected);
}

#[test]
fn wt_stream_caps_release_slots_on_drop() {
    let options = WispServerOptions {
        stream_limit_total: 1,
        stream_limit_per_host: 1,
        ..WispServerOptions::default()
    };
    let caps = Arc::new(WtStreamCaps::new(&options));

    let guard = caps.try_acquire("example.com".to_owned()).unwrap();
    assert!(caps.try_acquire("other.example".to_owned()).is_none());
    drop(guard);
    assert!(caps.try_acquire("other.example".to_owned()).is_some());
}

#[test]
fn idle_limit_treats_zero_as_disabled() {
    assert_eq!(idle_limit(None, 600_000), Some(Duration::from_secs(600)));
    assert_eq!(
        idle_limit(Some(2_000), 600_000),
        Some(Duration::from_secs(2))
    );
    assert_eq!(idle_limit(Some(0), 600_000), None);
}

#[tokio::test]
async fn idle_timer_counts_activity_from_either_direction() {
    let activity = Activity::new();
    let idle = Some(Duration::from_millis(400));
    let expired = idle_expired(&activity, idle);
    tokio::pin!(expired);
    // Traffic every 100 ms, from whichever pump, keeps a 400 ms timer from
    // firing for well past 400 ms.
    for _ in 0..8 {
        tokio::select! {
            _ = &mut expired => panic!("an active stream must not idle out"),
            _ = tokio::time::sleep(Duration::from_millis(100)) => activity.touch(),
        }
    }
    tokio::time::timeout(Duration::from_secs(5), &mut expired)
        .await
        .expect("a quiet stream idles out");
}

#[tokio::test]
async fn zero_idle_timeout_never_fires() {
    let activity = Activity::new();
    assert!(
        tokio::time::timeout(Duration::from_millis(200), idle_expired(&activity, None))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn udp_open_replies_keep_request_order() {
    let (writer, mut replies) = mpsc::channel::<Bytes>(8);
    let mut tail: Option<oneshot::Receiver<()>> = None;
    let mut turn = || {
        let (done, next) = oneshot::channel();
        UdpReplyTurn {
            after: tail.replace(next),
            done,
        }
    };
    let (first, second, third) = (turn(), turn(), turn());
    // The later opens finish first; their replies still wait their turn.
    let late = tokio::spawn({
        let writer = writer.clone();
        async move {
            third.reply(&writer, Bytes::from_static(b"3")).await;
        }
    });
    let middle = tokio::spawn({
        let writer = writer.clone();
        async move {
            second.reply(&writer, Bytes::from_static(b"2")).await;
        }
    });
    tokio::task::yield_now().await;
    assert!(
        replies.try_recv().is_err(),
        "nothing before the first reply"
    );
    first.reply(&writer, Bytes::from_static(b"1")).await;
    late.await.unwrap();
    middle.await.unwrap();
    let order: Vec<Bytes> = std::iter::from_fn(|| replies.try_recv().ok()).collect();
    assert_eq!(order, [&b"1"[..], b"2", b"3"]);
}

#[tokio::test]
async fn dropped_udp_reply_turn_frees_the_next() {
    let (writer, mut replies) = mpsc::channel::<Bytes>(8);
    let (done, next) = oneshot::channel();
    drop(done);
    let (later_done, _) = oneshot::channel();
    UdpReplyTurn {
        after: Some(next),
        done: later_done,
    }
    .reply(&writer, Bytes::from_static(b"after a cancelled open"))
    .await;
    assert_eq!(
        replies.try_recv().unwrap(),
        Bytes::from_static(b"after a cancelled open")
    );
}

#[test]
fn wt_stream_caps_apply_per_host_limit() {
    let options = WispServerOptions {
        stream_limit_total: 3,
        stream_limit_per_host: 1,
        ..WispServerOptions::default()
    };
    let caps = Arc::new(WtStreamCaps::new(&options));

    let _first = caps.try_acquire("example.com".to_owned()).unwrap();
    assert!(caps.try_acquire("example.com".to_owned()).is_none());
    assert!(caps.try_acquire("other.example".to_owned()).is_some());
}
