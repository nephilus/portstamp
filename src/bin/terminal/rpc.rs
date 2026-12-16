use portstamp::protocol::{Reply, Request, call};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReplyKind {
    Intake,
    Start,
    Active,
    Status,
    History,
    Objects,
    Cancel,
    Retry,
    Export,
    Waiver,
    Release,
    Device,
    Cleanup,
    Audit,
}

pub struct Answer {
    pub kind: ReplyKind,
    pub result: std::io::Result<Reply>,
}

pub struct Client {
    socket: PathBuf,
    tx: Sender<Request>,
    rx: Receiver<Answer>,
    /// Replies still owed, in send order. A disconnected jobd answers with an error, so pending
    /// entries only drain through `take_pending`; the oldest is the one that answer belongs to.
    pending: VecDeque<ReplyKind>,
}

impl Client {
    pub fn spawn(socket: &Path) -> Self {
        let (tx, requests) = mpsc::channel::<Request>();
        let (answers, rx) = mpsc::channel::<Answer>();
        let path = Arc::new(socket.to_path_buf());
        thread::Builder::new()
            .name("rpc".into())
            .spawn(move || {
                for request in requests {
                    let kind = classify(&request);
                    let result = call(&path, &request);
                    if answers.send(Answer { kind, result }).is_err() {
                        break;
                    }
                }
            })
            .expect("spawn rpc thread");
        Self {
            socket: socket.to_path_buf(),
            tx,
            rx,
            pending: VecDeque::new(),
        }
    }

    pub fn send(&mut self, request: Request) {
        self.pending.push_back(classify(&request));
        let _ = self.tx.send(request);
    }

    pub fn try_recv(&self) -> Option<Answer> {
        self.rx.try_recv().ok()
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    pub fn take_pending(&mut self, kind: ReplyKind) {
        if self.pending.front() == Some(&kind) {
            self.pending.pop_front();
        } else if let Some(index) = self.pending.iter().position(|k| *k == kind) {
            // The rpc thread answers in send order, so this is only reached when an earlier
            // request's answer was consumed elsewhere; drop the stale entry rather than keep it.
            self.pending.remove(index);
        }
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }
}

fn classify(request: &Request) -> ReplyKind {
    match request {
        Request::Intake { .. } => ReplyKind::Intake,
        Request::Start { .. } => ReplyKind::Start,
        Request::Active => ReplyKind::Active,
        Request::Status { .. } => ReplyKind::Status,
        Request::History { .. } => ReplyKind::History,
        Request::Objects { .. } => ReplyKind::Objects,
        Request::Cancel { .. } => ReplyKind::Cancel,
        Request::Retry { .. } => ReplyKind::Retry,
        Request::Export { .. } => ReplyKind::Export,
        Request::WaiverRequest { .. }
        | Request::WaiverImport { .. }
        | Request::WaiverShow { .. }
        | Request::WaiverList { .. }
        | Request::WaiverQueue { .. } => ReplyKind::Waiver,
        Request::ReleaseProfiles
        | Request::ReleaseRequest { .. }
        | Request::ReleaseImport { .. }
        | Request::ReleaseShow { .. }
        | Request::ReleaseQueue { .. }
        | Request::ReleaseStatus { .. }
        | Request::ReleaseDeliver { .. }
        | Request::DeliveryVerify { .. } => ReplyKind::Release,
        Request::DeviceMount { .. }
        | Request::DeviceRelease { .. }
        | Request::DeviceGrants { .. }
        | Request::DeviceAllowlistRequest { .. }
        | Request::DeviceAllowlistImport { .. }
        | Request::DeviceAllowlistShow { .. }
        | Request::DeviceAllowlistList { .. }
        | Request::DeviceAllowlistQueue { .. } => ReplyKind::Device,
        Request::DerivedCleanup { .. } => ReplyKind::Cleanup,
        Request::Audit | Request::AuditClearanceImport { .. } => ReplyKind::Audit,
    }
}
