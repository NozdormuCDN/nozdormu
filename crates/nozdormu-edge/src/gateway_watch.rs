use nozdormu_edge_agent::AgentConfig;
use nozdormu_gateway_ir::{GatewaySnapshot, ProviderEvent};
use nozdormu_node::{Error, WatchFrame};
use nozdormu_proto::{CAP_GATEWAY_V3, CtrlToEdgeFrame, Revision};
use serde::Deserialize;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep, sleep_until};

#[derive(Deserialize)]
#[serde(try_from = "CtrlToEdgeFrame")]
struct Update {
    revision: u64,
    event: ProviderEvent,
}

impl TryFrom<CtrlToEdgeFrame> for Update {
    type Error = Error;

    fn try_from(frame: CtrlToEdgeFrame) -> Result<Self, Error> {
        match frame {
            CtrlToEdgeFrame::GatewaySnapshotV3 {
                generation,
                revision,
                payload_json,
            } => {
                let snapshot: Box<GatewaySnapshot> = serde_json::from_slice(&payload_json)?;
                if (snapshot.generation, snapshot.revision) != (generation, revision)
                    || snapshot.auto_tls.is_some()
                {
                    return Err(Error::Protocol(
                        "inconsistent or locally managed WatchHub snapshot",
                    ));
                }
                Ok(Self {
                    revision,
                    event: ProviderEvent::FullSnapshot(snapshot),
                })
            }
            CtrlToEdgeFrame::EndpointDeltaV3 {
                revision,
                payload_json,
            } => Ok(Self {
                revision,
                event: ProviderEvent::EndpointDelta(serde_json::from_slice(&payload_json)?),
            }),
            _ => Err(Error::Protocol("expected a Kubernetes WatchHub frame")),
        }
    }
}

impl WatchFrame for Update {
    fn confirms_session(&self) -> bool {
        matches!(self.event, ProviderEvent::FullSnapshot(_))
    }
}

pub(super) fn spawn(
    agent: AgentConfig,
    events: mpsc::Sender<ProviderEvent>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let client = agent.node_client();
        let capabilities = [CAP_GATEWAY_V3.to_owned()];
        let mut delay = agent.reconnect_base_delay;
        let run = async {
            loop {
                let result: Result<(), Error> = async {
                    let mut session = client.watch::<Update>(Revision::ZERO, &capabilities).await?;
                    delay = agent.reconnect_base_delay;
                    let mut revision = 0_u64;
                    loop {
                        tokio::select! {
                            () = sleep_until(session.renew_at()) => {
                                if let Err(error) = session.rotate(&client, Revision::ZERO, &capabilities).await {
                                    tracing::warn!(%error, "Kubernetes WatchHub certificate rotation deferred");
                                }
                            }
                            update = session.receive() => {
                                let update = update?;
                                if !update.confirms_session() && revision.checked_add(1) != Some(update.revision) {
                                    return Err(Error::Protocol("missing Kubernetes endpoint revision"));
                                }
                                revision = update.revision;
                                if events.send(update.event).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                    }
                }.await;
                let Err(error) = result else { break };
                tracing::warn!(%error, "Kubernetes WatchHub disconnected");
                sleep(delay).await;
                delay = (delay * 2).min(agent.reconnect_max_delay);
            }
        };
        tokio::select! {
            () = run => {}
            _ = shutdown.changed() => {}
            () = events.closed() => {}
        }
    })
}
