//! The channel state machine.
//!
//! Kept separate from the websocket so the whole join/update conversation can
//! be driven against a fake transport in tests — the parts most likely to be
//! wrong are the frames, not the socket.

use serde_json::{json, Value};

use crate::config::Config;
use crate::error::Error;
use crate::extensions::{Extensions, LogLine, Outgoing, EXTENSIONS_TOPIC};
use crate::message::{CONSOLE_TOPIC, CONSOLE_VERSION};
use crate::message::{encode_frame, event, Frame, Message, RefGenerator, CONTROL_TOPIC, DEVICE_TOPIC};
use crate::metadata::{BootReport, FirmwareMetadata};
use crate::update::{Stage, UpdateDecision, UpdatePayload, MIN_RESCHEDULE_MINUTES};

/// A bidirectional frame channel. Implemented over `esp_websocket_client` on
/// device, and over a queue in tests.
pub trait Transport {
    fn send(&mut self, frame: &str) -> Result<(), Error>;
    /// `None` means nothing arrived before the timeout.
    fn recv(&mut self) -> Result<Option<String>, Error>;

    /// A binary frame, which is how the msgpack serializer writes. A
    /// transport that only carries text refuses it.
    fn send_binary(&mut self, _frame: &[u8]) -> Result<(), Error> {
        Err(Error::Transport("this transport carries text frames only".into()))
    }

    /// The next frame of either kind. For a transport that only carries
    /// text, that is `recv`.
    fn recv_frame(&mut self) -> Result<Option<Frame>, Error> {
        Ok(self.recv()?.map(Frame::Text))
    }
}

/// What the application must decide.
pub trait UpdateHandler {
    /// Whether to apply an available update. Defaults to applying.
    fn update_available(&mut self, _update: &UpdatePayload) -> UpdateDecision {
        UpdateDecision::Apply
    }

    fn progress(&mut self, _stage: Stage, _percent: u8) {}
}

/// An `UpdateHandler` that always applies.
pub struct AlwaysApply;
impl UpdateHandler for AlwaysApply {}

/// Something the run loop must act on outside the channel conversation.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// The platform asked for a reading only the application can produce.
    /// The caller answers with [`Link::send_extension`].
    Extension(Vec<Outgoing>),
    None,
    /// Download and apply this image, then reboot.
    ApplyUpdate(Box<UpdatePayload>),
    /// An operator pressed Reboot. Say so, then restart.
    Reboot,
    /// An operator pressed Identify. Blink something.
    Identify,
    /// Someone typed at the console. The caller runs the commands and answers
    /// with [`Link::send_console`].
    Console(String),
    /// The console session was restarted; discard any part-typed line.
    ConsoleRestart,
    /// The server closed or errored the channel; reconnect.
    Reconnect,
}

pub struct Link {
    config: Config,
    metadata: FirmwareMetadata,
    refs: RefGenerator,
    join_ref: Option<String>,
    extensions: Extensions,
    extensions_join_ref: Option<String>,
    console_join_ref: Option<String>,
    console_wanted: bool,
    joined: bool,
    downloading: Option<String>,
    /// The `update_id` of the update this device is working on.
    update_id: Option<String>,
    /// The last heartbeat's ref until its reply arrives.
    heartbeat_ref: Option<String>,
}

impl Link {
    pub fn new(config: Config, metadata: FirmwareMetadata) -> Self {
        let enabled = config.extensions;

        Self {
            config,
            metadata,
            refs: RefGenerator::default(),
            join_ref: None,
            extensions: Extensions::new(enabled),
            extensions_join_ref: None,
            console_join_ref: None,
            console_wanted: false,
            joined: false,
            downloading: None,
            update_id: None,
            heartbeat_ref: None,
        }
    }

    /// Record that this device is part-way through downloading `uuid`.
    ///
    /// Reported on the next join. NervesHub treats a device that joins *without*
    /// `currently_downloading_uuid` as idle and clears any inflight update it
    /// has for it — so a device that reconnects mid-download and stays silent
    /// loses the server's record of the update in progress.
    pub fn set_downloading(&mut self, uuid: Option<String>) {
        self.downloading = uuid;
    }

    /// Record the update this device is working on, by its
    /// [`update_id`](UpdatePayload::update_id).
    ///
    /// Set it when the device takes an update, and keep it until the device
    /// reboots into the new firmware, including after `completed` while the
    /// reboot waits. Clear it once the update ends without being installed,
    /// after its `failed` has been sent. While it's set, every
    /// [`send_progress`](Self::send_progress) and
    /// [`send_status`](Self::send_status) carries it as `update_id`, and a
    /// join carries it as `current_update_id`, so NervesHub applies each to
    /// this update and not to one it started since. `None`, or an update from
    /// a server that sent no ID, leaves the key out of all of them.
    pub fn set_update_id(&mut self, update_id: Option<String>) {
        self.update_id = update_id;
    }

    /// The update this device is working on, as set by
    /// [`set_update_id`](Self::set_update_id).
    pub fn update_id(&self) -> Option<&str> {
        self.update_id.as_deref()
    }

    pub fn joined(&self) -> bool {
        self.joined
    }

    /// Send `phx_join`. The reply is handled by `handle_frame`.
    pub fn send_join<T: Transport>(
        &mut self,
        transport: &mut T,
        boot: BootReport,
    ) -> Result<(), Error> {
        let reference = self.refs.next_ref();
        self.join_ref = Some(reference.clone());
        self.joined = false;

        let params = self.metadata.join_params(
            &self.config.device_api_version,
            self.downloading.as_deref(),
            self.update_id.as_deref(),
            boot,
        );

        self.send(
            transport,
            Message::new(DEVICE_TOPIC, event::JOIN, params),
            Some(reference),
        )
    }

    pub fn send_heartbeat<T: Transport>(&mut self, transport: &mut T) -> Result<(), Error> {
        let reference = self.refs.next_ref();
        self.heartbeat_ref = Some(reference.clone());

        // Heartbeats go to the "phoenix" topic and carry no join_ref.
        let message = Message::new(CONTROL_TOPIC, event::HEARTBEAT, json!({}));
        self.write(transport, &message.with_refs(None, Some(reference)))
    }

    /// Whether the last heartbeat is still waiting for its reply.
    ///
    /// Asked when the next one is due, as Phoenix's own clients do (phoenix.js,
    /// Slipstream): a reply that hasn't come back in a whole interval means the
    /// connection is gone, whatever TCP says. A proxy in the path can keep the
    /// socket looking healthy -- answering keepalives, taking writes -- long
    /// after nothing behind it is listening.
    pub fn heartbeat_unanswered(&self) -> bool {
        self.heartbeat_ref.is_some()
    }

    pub fn send_progress<T: Transport>(
        &mut self,
        transport: &mut T,
        stage: Stage,
        percent: u8,
    ) -> Result<(), Error> {
        let mut payload = json!({"value": percent, "stage": stage.as_str()});

        if let Some(update_id) = self.update_id.as_deref() {
            payload["update_id"] = json!(update_id);
        }

        let reference = self.refs.next_ref();

        self.send(
            transport,
            Message::new(DEVICE_TOPIC, event::UPDATE_PROGRESS, payload),
            Some(reference),
        )
    }

    pub fn send_firmware_validated<T: Transport>(
        &mut self,
        transport: &mut T,
    ) -> Result<(), Error> {
        let reference = self.refs.next_ref();

        self.send(
            transport,
            Message::new(DEVICE_TOPIC, event::FIRMWARE_VALIDATED, json!({})),
            Some(reference),
        )
    }

    /// Send a `status_update` about the update this device is working on (see
    /// [`set_update_id`](Self::set_update_id)), with `extra`'s keys alongside
    /// `status`.
    pub fn send_status<T: Transport>(
        &mut self,
        transport: &mut T,
        status: &str,
        extra: Value,
    ) -> Result<(), Error> {
        let update_id = self.update_id.clone();
        self.send_status_about(transport, update_id.as_deref(), status, extra)
    }

    /// A `status_update` about the update `update_id` names, which need not be
    /// the one the device is working on: a declined offer is reported under
    /// its own ID.
    fn send_status_about<T: Transport>(
        &mut self,
        transport: &mut T,
        update_id: Option<&str>,
        status: &str,
        extra: Value,
    ) -> Result<(), Error> {
        let mut payload = json!({"status": status});

        if let Some(update_id) = update_id {
            payload["update_id"] = json!(update_id);
        }

        if let Some(extra) = extra.as_object() {
            for (key, value) in extra {
                payload[key] = value.clone();
            }
        }

        let reference = self.refs.next_ref();

        self.send(
            transport,
            Message::new(DEVICE_TOPIC, event::STATUS_UPDATE, payload),
            Some(reference),
        )
    }

    pub fn send_rebooting<T: Transport>(&mut self, transport: &mut T) -> Result<(), Error> {
        let reference = self.refs.next_ref();

        self.send(
            transport,
            Message::new(DEVICE_TOPIC, event::REBOOTING, json!({})),
            Some(reference),
        )
    }

    /// Feed one received frame in; get back what the caller must do.
    pub fn handle_frame<T: Transport, H: UpdateHandler>(
        &mut self,
        transport: &mut T,
        handler: &mut H,
        frame: &str,
    ) -> Result<Action, Error> {
        self.handle_message(transport, handler, Message::decode(frame)?)
    }

    /// Like [`handle_frame`](Self::handle_frame), for a frame of either kind.
    pub fn handle<T: Transport, H: UpdateHandler>(
        &mut self,
        transport: &mut T,
        handler: &mut H,
        frame: &Frame,
    ) -> Result<Action, Error> {
        self.handle_message(transport, handler, Message::decode_frame(frame)?)
    }

    fn handle_message<T: Transport, H: UpdateHandler>(
        &mut self,
        transport: &mut T,
        handler: &mut H,
        message: Message,
    ) -> Result<Action, Error> {
        if message.topic == EXTENSIONS_TOPIC {
            return self.handle_extension_frame(transport, &message);
        }

        if message.topic == CONSOLE_TOPIC {
            return self.handle_console_frame(transport, &message);
        }

        // Only heartbeats go to "phoenix", so a reply there is a heartbeat's.
        // Any reply proves the server is there, whatever its status.
        if message.topic == CONTROL_TOPIC {
            let answers_heartbeat = message.event == event::REPLY
                && message.reference.is_some()
                && message.reference == self.heartbeat_ref;
            if answers_heartbeat {
                self.heartbeat_ref = None;
            }
            return Ok(Action::None);
        }

        match message.event.as_str() {
            event::REPLY => self.handle_reply(transport, handler, &message),
            event::UPDATE => {
                let payload = UpdatePayload::parse(&message.payload)?;
                self.decide(transport, handler, payload)
            }
            event::REBOOT => Ok(Action::Reboot),
            event::IDENTIFY => Ok(Action::Identify),
            // Joined by the agent's loop, which has the clock that decides
            // what an invitation that never comes means.
            event::EXTENSIONS_GET => {
                self.extensions.on_invitation(&message.payload);
                Ok(Action::None)
            }
            event::CLOSE | event::ERROR => {
                self.joined = false;
                self.extensions.disconnected();
                Ok(Action::Reconnect)
            }
            _ => Ok(Action::None),
        }
    }

    /// Ask for the terminal. Off unless the application called
    /// `Agent::with_console`, because it is a remote command surface.
    pub fn want_console(&mut self) {
        self.console_wanted = true;
    }

    pub fn console_wanted(&self) -> bool {
        self.console_wanted
    }

    pub fn console_joined(&self) -> bool {
        self.console_join_ref.is_some()
    }

    /// Join the terminal channel.
    pub fn send_console_join<T: Transport>(&mut self, transport: &mut T) -> Result<(), Error> {
        let reference = self.refs.next_ref();
        self.console_join_ref = Some(reference.clone());

        // Not `send`, which stamps the *device* channel's join_ref on whatever
        // it is given. A join carries its own ref in both positions, and that
        // ref is what every later frame on the topic is labelled with.
        let message = Message::new(
            CONSOLE_TOPIC,
            event::JOIN,
            json!({"console_version": CONSOLE_VERSION}),
        )
        .with_refs(Some(reference.clone()), Some(reference));

        self.write(transport, &message)
    }

    /// Write to the terminal.
    ///
    /// A terminal expects `\r\n`, not `\n`: without the carriage return each
    /// line starts where the last one ended and the output walks off to the
    /// right.
    pub fn send_console<T: Transport>(&mut self, transport: &mut T, text: &str) -> Result<(), Error> {
        if text.is_empty() {
            return Ok(());
        }

        let reference = self.refs.next_ref();

        let message = Message::new(CONSOLE_TOPIC, event::UP, json!({"data": text}))
            .with_refs(self.console_join_ref.clone(), Some(reference));

        self.write(transport, &message)
    }

    fn handle_console_frame<T: Transport>(
        &mut self,
        transport: &mut T,
        message: &Message,
    ) -> Result<Action, Error> {
        match message.event.as_str() {
            // The join being accepted is the first and only chance to put
            // something in the scrollback before anyone attaches. Without it,
            // opening the terminal on a device nobody has typed at yet shows an
            // empty screen, which reads as a device that is not answering
            // rather than one waiting to be asked.
            event::REPLY => {
                let is_join_reply = self.console_join_ref.as_deref() == message.reference.as_deref();

                if is_join_reply {
                    self.send_console(transport, crate::console::PROMPT)?;
                }

                Ok(Action::None)
            }

            event::DOWN => match message.payload.get("data").and_then(|d| d.as_str()) {
                Some(data) => Ok(Action::Console(data.to_string())),
                None => Ok(Action::None),
            },

            event::RESTART => Ok(Action::ConsoleRestart),

            // Declined rather than ignored. The upload is part of the channel
            // and has no use here, and a UI waiting for an acknowledgement it
            // will never get looks like a device that has stopped answering.
            event::FILE_DATA_START | event::FILE_DATA | event::FILE_DATA_STOP => {
                self.send_console(
                    transport,
                    "\r\nfile transfer is not supported on this device\r\n",
                )?;

                Ok(Action::None)
            }

            _ => Ok(Action::None),
        }
    }

    /// Whether the application asked for any extension.
    pub fn extensions_wanted(&self) -> bool {
        self.extensions.wanted()
    }

    pub fn extensions_joined(&self) -> bool {
        self.extensions.joined()
    }

    /// Whether the platform has sent `extensions:get`.
    pub fn extensions_invited(&self) -> bool {
        self.extensions.invited()
    }

    /// Whether log lines go as batches rather than one at a time.
    pub fn logging_batched(&self) -> bool {
        self.extensions.logging_batched()
    }

    /// Whether the platform attached logging, which is the only state in which
    /// sending a line does anything.
    pub fn logging_attached(&self) -> bool {
        self.extensions.is_attached(crate::extensions::LOGGING)
    }

    /// What the platform attached, which is not necessarily what was offered.
    pub fn attached_extensions(&self) -> &[String] {
        self.extensions.attached()
    }

    /// Join the extensions channel. Only after the device channel is joined —
    /// the platform decides what to attach from the device's product, which it
    /// knows once the device has identified itself.
    pub fn send_extensions_join<T: Transport>(&mut self, transport: &mut T) -> Result<(), Error> {
        let (reference, message) = self.extensions.join_message(&mut self.refs);
        self.extensions_join_ref = Some(reference.clone());

        self.write(transport, &message.with_refs(Some(reference.clone()), Some(reference)))
    }

    /// Perform frames produced by the extensions state machine.
    pub fn send_extension<T: Transport>(
        &mut self,
        transport: &mut T,
        outgoing: Vec<Outgoing>,
    ) -> Result<(), Error> {
        for out in outgoing {
            if let Outgoing::Send { event, payload } = out {
                let reference = self.refs.next_ref();
                let message = Message::new(EXTENSIONS_TOPIC, &event, payload)
                    .with_refs(self.extensions_join_ref.clone(), Some(reference));
                self.write(transport, &message)?;
            }
        }

        Ok(())
    }

    /// The frames answering a location request.
    pub fn location_answer(&self, location: Option<crate::extensions::Location>) -> Vec<Outgoing> {
        self.extensions.location(location)
    }

    /// The frames answering a health check.
    pub fn health_answer(&self, report: &crate::extensions::HealthReport) -> Vec<Outgoing> {
        self.extensions.health(report)
    }

    /// Send a log line, if the logging extension is attached.
    pub fn send_log<T: Transport>(
        &mut self,
        transport: &mut T,
        line: &LogLine,
    ) -> Result<(), Error> {
        let outgoing = self.extensions.log(line);
        self.send_extension(transport, outgoing)
    }

    /// Send log lines, batched if the attached version batches, if the
    /// logging extension is attached.
    ///
    /// A batch is written from the lines into a frame of about the size it
    /// needs, never built as a `Value`: on a device, building it was most of
    /// what sending the log cost (see [`LogBatch`](crate::extensions::LogBatch)).
    pub fn send_logs<T: Transport>(
        &mut self,
        transport: &mut T,
        lines: &[LogLine],
    ) -> Result<(), Error> {
        if let Some(batch) = self.extensions.log_batch(lines) {
            let reference = self.refs.next_ref();
            let frame = encode_frame(
                self.config.serializer,
                self.extensions_join_ref.as_deref(),
                Some(&reference),
                EXTENSIONS_TOPIC,
                "logging:send",
                &batch,
                batch.len_estimate(),
            )?;
            return send_frame(transport, frame);
        }

        let outgoing = self.extensions.logs(lines);
        self.send_extension(transport, outgoing)
    }

    fn handle_extension_frame<T: Transport>(
        &mut self,
        transport: &mut T,
        message: &Message,
    ) -> Result<Action, Error> {
        if message.event == event::REPLY {
            let is_join_reply =
                self.extensions_join_ref.as_deref() == message.reference.as_deref();

            if is_join_reply {
                let response = message.reply_response().cloned().unwrap_or(Value::Array(vec![]));
                let confirmations = self.extensions.on_join_reply(&response);
                self.send_extension(transport, confirmations)?;
            }

            return Ok(Action::None);
        }

        let outgoing = self.extensions.on_event(&message.event, &message.payload);

        if outgoing.is_empty() {
            Ok(Action::None)
        } else {
            Ok(Action::Extension(outgoing))
        }
    }

    fn handle_reply<T: Transport, H: UpdateHandler>(
        &mut self,
        transport: &mut T,
        handler: &mut H,
        message: &Message,
    ) -> Result<Action, Error> {
        let is_join_reply = self.join_ref.as_deref() == message.reference.as_deref();

        if !is_join_reply {
            return Ok(Action::None);
        }

        if !message.is_ok_reply_to(self.join_ref.as_deref().unwrap_or_default()) {
            let reason = message
                .reply_response()
                .and_then(|r| r.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();

            return Err(Error::JoinRefused(reason));
        }

        self.joined = true;

        // NervesHub answers the join with the update payload, so a device that
        // rebooted mid-update picks it straight back up without waiting to be
        // told again.
        match message.reply_response() {
            Some(response) => {
                let payload = UpdatePayload::parse(response)?;
                self.decide(transport, handler, payload)
            }
            None => Ok(Action::None),
        }
    }

    fn decide<T: Transport, H: UpdateHandler>(
        &mut self,
        transport: &mut T,
        handler: &mut H,
        payload: UpdatePayload,
    ) -> Result<Action, Error> {
        if payload.actionable().is_none() {
            return Ok(Action::None);
        }

        // A declined offer is reported under its own ID: the device never
        // started working on it.
        let update_id = payload.update_id.as_deref();

        match handler.update_available(&payload) {
            UpdateDecision::Apply => Ok(Action::ApplyUpdate(Box::new(payload))),

            UpdateDecision::Ignore { reason } => {
                self.send_status_about(transport, update_id, "ignored", json!({"reason": reason}))?;
                Ok(Action::None)
            }

            UpdateDecision::Reschedule {
                delay_minutes,
                reason,
            } => {
                // `delay_for` is in minutes, and never under the minimum
                // nerves_hub_link uses.
                let delay_for = delay_minutes.max(MIN_RESCHEDULE_MINUTES);
                self.send_status_about(
                    transport,
                    update_id,
                    "rescheduled",
                    json!({"delay_for": delay_for, "reason": reason}),
                )?;

                // What was sent, which is not what was asked for below the
                // minimum.
                log::info!("update rescheduled for {delay_for} min: {reason}");
                Ok(Action::None)
            }
        }
    }

    fn send<T: Transport>(
        &self,
        transport: &mut T,
        message: Message,
        reference: Option<String>,
    ) -> Result<(), Error> {
        self.write(transport, &message.with_refs(self.join_ref.clone(), reference))
    }

    /// Every frame goes out through here, in the serializer the socket URL
    /// asked for: the server reads nothing else on that socket.
    fn write<T: Transport>(&self, transport: &mut T, message: &Message) -> Result<(), Error> {
        send_frame(transport, message.encode_as(self.config.serializer)?)
    }
}

fn send_frame<T: Transport>(transport: &mut T, frame: Frame) -> Result<(), Error> {
    match frame {
        Frame::Text(text) => transport.send(&text),
        Frame::Binary(bytes) => transport.send_binary(&bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Credentials};

    #[derive(Default)]
    struct FakeTransport {
        sent: Vec<String>,
    }

    impl Transport for FakeTransport {
        fn send(&mut self, frame: &str) -> Result<(), Error> {
            self.sent.push(frame.to_string());
            Ok(())
        }

        fn recv(&mut self) -> Result<Option<String>, Error> {
            Ok(None)
        }
    }

    impl FakeTransport {
        fn last(&self) -> Message {
            Message::decode(self.sent.last().expect("nothing sent")).unwrap()
        }
    }

    struct Decider(UpdateDecision);

    impl UpdateHandler for Decider {
        fn update_available(&mut self, _update: &UpdatePayload) -> UpdateDecision {
            self.0.clone()
        }
    }

    fn link() -> Link {
        let config = Config::new(
            "devices.test",
            Credentials::client_certificate(b"cert-pem".to_vec(), b"key-pem".to_vec()).unwrap(),
        );

        let metadata = FirmwareMetadata {
            project_name: "my_app".into(),
            version: "1.0.0".into(),
            app_elf_sha256: "ab".repeat(32),
            idf_ver: "v5.2.1".into(),
            chip_id: 9,
        };

        Link::new(config, metadata)
    }

    fn update_response() -> Value {
        json!({
            "update_available": true,
            "firmware_url": "https://example.test/fw.bin",
            "firmware_meta": {"uuid": "uuid-1"},
            "size": 1024,
            "checksum": "DEADBEEF"
        })
    }

    #[test]
    fn join_targets_the_unqualified_device_topic() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let sent = transport.last();
        assert_eq!(sent.topic, "device");
        assert_eq!(sent.event, "phx_join");
        assert_eq!(sent.payload["update_tool"], "esp-idf");
        // join_ref and ref are the same on the join frame.
        assert_eq!(sent.join_ref, sent.reference);
    }

    // Without this, NervesHub clears the inflight update on reconnect because
    // it takes a silent device to be idle.
    #[test]
    fn a_download_in_progress_is_reported_on_join() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.set_downloading(Some("uuid-in-flight".into()));
        link.send_join(&mut transport, BootReport::default()).unwrap();

        assert_eq!(
            transport.last().payload["currently_downloading_uuid"],
            "uuid-in-flight"
        );
    }

    #[test]
    fn an_idle_device_sends_no_currently_downloading_uuid() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        assert!(transport
            .last()
            .payload
            .get("currently_downloading_uuid")
            .is_none());
    }

    const UPDATE_ID: &str = "4f1c2a9e-8d3b-4c6a-9e2f-1a2b3c4d5e6f";

    // A rejoin while the device is still working on an update keeps that
    // attempt. Without the ID, NervesHub abandons it, and counts a failure
    // for one that may already have completed.
    #[test]
    fn the_update_in_progress_is_named_on_join() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.set_downloading(Some("uuid-in-flight".into()));
        link.set_update_id(Some(UPDATE_ID.into()));
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let params = transport.last().payload;
        assert_eq!(params["current_update_id"], UPDATE_ID);
        // Still sent: a server before update IDs reads only this.
        assert_eq!(params["currently_downloading_uuid"], "uuid-in-flight");
    }

    // After `completed`, the image is no longer downloading but the update
    // isn't over until the reboot.
    #[test]
    fn a_completed_update_waiting_on_its_reboot_is_still_named_on_join() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.set_update_id(Some(UPDATE_ID.into()));
        link.set_downloading(None);
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let params = transport.last().payload;
        assert_eq!(params["current_update_id"], UPDATE_ID);
        assert!(params.get("currently_downloading_uuid").is_none());
    }

    #[test]
    fn an_update_given_up_on_is_not_named_on_join() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.set_update_id(Some(UPDATE_ID.into()));
        link.set_update_id(None);
        link.send_join(&mut transport, BootReport::default()).unwrap();

        assert!(transport.last().payload.get("current_update_id").is_none());
    }

    #[test]
    fn an_idle_device_sends_no_current_update_id() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        assert!(transport.last().payload.get("current_update_id").is_none());
    }

    #[test]
    fn progress_and_status_name_the_update_in_progress() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();
        link.set_update_id(Some(UPDATE_ID.into()));

        link.send_progress(&mut transport, Stage::Downloading, 42).unwrap();
        let progress = transport.last();
        assert_eq!(progress.event, "update_progress");
        assert_eq!(progress.payload["update_id"], UPDATE_ID);
        assert_eq!(progress.payload["value"], 42);

        for status in ["completed", "failed"] {
            link.send_status(&mut transport, status, json!({"reason": "x"})).unwrap();
            let sent = transport.last();
            assert_eq!(sent.event, "status_update");
            assert_eq!(sent.payload["status"], status);
            assert_eq!(sent.payload["update_id"], UPDATE_ID, "{status}");
            assert_eq!(sent.payload["reason"], "x");
        }
    }

    // A server before update IDs sends none, and gets reports exactly as
    // before: no key rather than null or "".
    #[test]
    fn without_an_update_id_reports_leave_the_key_out() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        link.send_progress(&mut transport, Stage::Downloading, 42).unwrap();
        assert!(transport.last().payload.get("update_id").is_none());

        link.send_status(&mut transport, "completed", json!({})).unwrap();
        assert!(transport.last().payload.get("update_id").is_none());
    }

    fn update_with_id(update_id: &str) -> String {
        let mut response = update_response();
        response["update_id"] = json!(update_id);
        format!(r#"[null,null,"device","update",{response}]"#)
    }

    #[test]
    fn an_ignored_update_is_reported_under_its_id() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let mut handler = Decider(UpdateDecision::Ignore {
            reason: "on battery".into(),
        });
        link.handle_frame(&mut transport, &mut handler, &update_with_id(UPDATE_ID))
            .unwrap();

        let sent = transport.last();
        assert_eq!(sent.payload["status"], "ignored");
        assert_eq!(sent.payload["update_id"], UPDATE_ID);
    }

    #[test]
    fn a_rescheduled_update_is_reported_under_its_id() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let mut handler = Decider(UpdateDecision::Reschedule {
            delay_minutes: 15,
            reason: "busy".into(),
        });
        link.handle_frame(&mut transport, &mut handler, &update_with_id(UPDATE_ID))
            .unwrap();

        let sent = transport.last();
        assert_eq!(sent.payload["status"], "rescheduled");
        assert_eq!(sent.payload["delay_for"], 15);
        assert_eq!(sent.payload["update_id"], UPDATE_ID);
    }

    // Declining an offer says nothing about the update the device is working
    // on, so the report names the offer.
    #[test]
    fn a_declined_offer_is_reported_under_its_own_id_not_the_one_in_progress() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();
        link.set_update_id(Some("the-one-in-progress".into()));

        let mut handler = Decider(UpdateDecision::Ignore {
            reason: "busy".into(),
        });
        link.handle_frame(&mut transport, &mut handler, &update_with_id(UPDATE_ID))
            .unwrap();
        assert_eq!(transport.last().payload["update_id"], UPDATE_ID);

        // And an offer without one goes without, rather than borrowing it.
        let frame = format!(r#"[null,null,"device","update",{}]"#, update_response());
        link.handle_frame(&mut transport, &mut handler, &frame).unwrap();
        assert!(transport.last().payload.get("update_id").is_none());

        assert_eq!(link.update_id(), Some("the-one-in-progress"));
    }

    #[test]
    fn a_declined_offer_without_an_id_is_reported_without_one() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let mut handler = Decider(UpdateDecision::Reschedule {
            delay_minutes: 15,
            reason: "busy".into(),
        });
        let frame = format!(r#"[null,null,"device","update",{}]"#, update_response());
        link.handle_frame(&mut transport, &mut handler, &frame).unwrap();

        let sent = transport.last();
        assert_eq!(sent.payload["status"], "rescheduled");
        assert!(sent.payload.get("update_id").is_none());
    }

    // The ID comes with the update in the join reply too, which is how an
    // update interrupted by a reboot comes back.
    #[test]
    fn an_update_in_the_join_reply_keeps_its_id() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let mut response = update_response();
        response["update_id"] = json!(UPDATE_ID);
        let frame =
            format!(r#"["1","1","device","phx_reply",{{"status":"ok","response":{response}}}]"#);

        match link.handle_frame(&mut transport, &mut AlwaysApply, &frame).unwrap() {
            Action::ApplyUpdate(payload) => {
                assert_eq!(payload.update_id.as_deref(), Some(UPDATE_ID))
            }
            other => panic!("expected an update, got {other:?}"),
        }
    }

    #[test]
    fn heartbeats_go_to_the_phoenix_topic_without_a_join_ref() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();
        link.send_heartbeat(&mut transport).unwrap();

        let sent = transport.last();
        assert_eq!(sent.topic, "phoenix");
        assert_eq!(sent.event, "heartbeat");
        assert_eq!(sent.join_ref, None);
    }

    fn heartbeat_reply_with(reference: &str, status: &str) -> String {
        format!(
            r#"[null,"{reference}","phoenix","phx_reply",{{"status":"{status}","response":{{}}}}]"#
        )
    }

    fn heartbeat_reply(reference: &str) -> String {
        heartbeat_reply_with(reference, "ok")
    }

    #[test]
    fn a_heartbeat_waits_for_its_reply() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        assert!(!link.heartbeat_unanswered(), "nothing sent yet");

        link.send_heartbeat(&mut transport).unwrap();
        assert!(link.heartbeat_unanswered());

        let reference = transport.last().reference.unwrap();
        let reply = heartbeat_reply(&reference);
        let action = link.handle_frame(&mut transport, &mut AlwaysApply, &reply).unwrap();
        assert_eq!(action, Action::None);
        assert!(!link.heartbeat_unanswered());
    }

    // A late reply to an earlier heartbeat says nothing about the latest one.
    #[test]
    fn only_the_last_heartbeats_reply_answers_it() {
        let (mut link, mut transport) = (link(), FakeTransport::default());

        link.send_heartbeat(&mut transport).unwrap();
        let first = transport.last().reference.unwrap();
        link.send_heartbeat(&mut transport).unwrap();

        link.handle_frame(&mut transport, &mut AlwaysApply, &heartbeat_reply(&first)).unwrap();
        assert!(link.heartbeat_unanswered());
    }

    // Phoenix answers a heartbeat it can't place with an error reply, and that
    // is still a server answering.
    #[test]
    fn an_error_reply_still_answers_a_heartbeat() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_heartbeat(&mut transport).unwrap();
        let reference = transport.last().reference.unwrap();

        let reply = heartbeat_reply_with(&reference, "error");
        link.handle_frame(&mut transport, &mut AlwaysApply, &reply).unwrap();
        assert!(!link.heartbeat_unanswered());
    }

    #[test]
    fn a_successful_join_reply_marks_the_link_joined() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let frame = r#"["1","1","device","phx_reply",{"status":"ok","response":{"update_available":false}}]"#;

        let action = link
            .handle_frame(&mut transport, &mut AlwaysApply, frame)
            .unwrap();

        assert!(link.joined());
        assert_eq!(action, Action::None);
    }

    /// Only binary: a msgpack link that wrote text would be refused by the
    /// server's serializer, which reads binary frames and nothing else.
    #[derive(Default)]
    struct BinaryTransport {
        sent: Vec<Vec<u8>>,
    }

    impl Transport for BinaryTransport {
        fn send(&mut self, frame: &str) -> Result<(), Error> {
            panic!("a msgpack link sent text: {frame}")
        }

        fn recv(&mut self) -> Result<Option<String>, Error> {
            Ok(None)
        }

        fn send_binary(&mut self, frame: &[u8]) -> Result<(), Error> {
            self.sent.push(frame.to_vec());
            Ok(())
        }
    }

    fn msgpack_link() -> Link {
        let mut link = link();
        link.config.serializer = crate::message::Serializer::MsgPack;
        link
    }

    #[test]
    fn a_msgpack_link_writes_binary_frames() {
        let (mut link, mut transport) = (msgpack_link(), BinaryTransport::default());

        link.send_join(&mut transport, BootReport::default()).unwrap();
        link.send_heartbeat(&mut transport).unwrap();

        let join = Message::decode_msgpack(&transport.sent[0]).unwrap();
        assert_eq!((join.topic.as_str(), join.event.as_str()), (DEVICE_TOPIC, event::JOIN));
        let heartbeat = Message::decode_msgpack(&transport.sent[1]).unwrap();
        assert_eq!(heartbeat.event, event::HEARTBEAT);
    }

    #[test]
    fn a_msgpack_join_reply_marks_the_link_joined() {
        let (mut link, mut transport) = (msgpack_link(), BinaryTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let reply = Message::new(
            DEVICE_TOPIC,
            event::REPLY,
            json!({"status": "ok", "response": {"update_available": false}}),
        )
        .with_refs(Some("1".into()), Some("1".into()))
        .encode_msgpack()
        .unwrap();

        let action = link.handle(&mut transport, &mut AlwaysApply, &Frame::Binary(reply)).unwrap();

        assert!(link.joined());
        assert_eq!(action, Action::None);
    }

    #[test]
    fn a_refused_join_is_an_error() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let frame = r#"["1","1","device","phx_reply",{"status":"error","response":{"reason":"could not connect"}}]"#;

        let err = link
            .handle_frame(&mut transport, &mut AlwaysApply, frame)
            .unwrap_err();

        assert!(matches!(err, Error::JoinRefused(reason) if reason == "could not connect"));
        assert!(!link.joined());
    }

    // NervesHub answers phx_join with the update payload, so an update
    // interrupted by a reboot resumes on reconnect without a second push.
    #[test]
    fn an_update_in_the_join_reply_is_acted_on() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let frame = format!(
            r#"["1","1","device","phx_reply",{{"status":"ok","response":{}}}]"#,
            update_response()
        );

        let action = link
            .handle_frame(&mut transport, &mut AlwaysApply, &frame)
            .unwrap();

        match action {
            Action::ApplyUpdate(payload) => {
                assert_eq!(
                    payload.firmware_url.as_deref(),
                    Some("https://example.test/fw.bin")
                )
            }
            other => panic!("expected an update, got {other:?}"),
        }
    }

    // Someone opening the terminal on a device nobody has typed at yet sees
    // whatever the server has buffered, which is nothing. A prompt written when
    // the channel opens is the difference between "waiting for you" and "not
    // answering".
    #[test]
    fn a_prompt_is_written_as_soon_as_the_console_opens() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();
        link.send_console_join(&mut transport).unwrap();

        let join_ref = transport.last().reference.unwrap();

        let frame = format!(
            r#"["{join_ref}","{join_ref}","console","phx_reply",{{"status":"ok","response":{{}}}}]"#
        );

        link.handle_frame(&mut transport, &mut AlwaysApply, &frame)
            .unwrap();

        let sent = transport.last();

        assert_eq!(sent.event, "up");
        assert_eq!(sent.payload["data"], json!(crate::console::PROMPT));
    }

    // Phoenix labels every frame on a topic with the ref of the join that
    // opened it, and a join carries its own ref in both positions. Stamping
    // the device channel's join_ref on a console join instead is silent: the
    // frame is well formed, the server does not answer, and the terminal looks
    // like a device that is simply not listening.
    #[test]
    fn a_console_join_carries_its_own_ref_in_both_positions() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();
        link.send_console_join(&mut transport).unwrap();

        let sent = transport.last();

        assert_eq!(sent.topic, "console");
        assert_eq!(sent.event, "phx_join");
        assert_eq!(sent.join_ref, sent.reference);
        assert!(sent.join_ref.is_some());
    }

    // The two commands NervesHub pushes at a device. `reconnect` is absent on
    // purpose -- see the note in `message::event`.
    #[test]
    fn a_reboot_request_is_acted_on() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let frame = r#"[null,null,"device","reboot",{}]"#;

        assert_eq!(
            link.handle_frame(&mut transport, &mut AlwaysApply, frame).unwrap(),
            Action::Reboot
        );
    }

    #[test]
    fn an_identify_request_is_acted_on() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let frame = r#"[null,null,"device","identify",{}]"#;

        assert_eq!(
            link.handle_frame(&mut transport, &mut AlwaysApply, frame).unwrap(),
            Action::Identify
        );
    }

    // `completed` says the image is written and the bootloader points at it.
    // The server records it against the inflight update, so the status has to
    // be exactly this string.
    #[test]
    fn a_completed_status_names_the_status_the_server_records() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();
        link.send_status(&mut transport, "completed", json!({})).unwrap();

        let sent = transport.last();
        assert_eq!(sent.topic, "device");
        assert_eq!(sent.event, "status_update");
        assert_eq!(sent.payload["status"], "completed");
    }

    #[test]
    fn a_pushed_update_is_acted_on() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let frame = format!(r#"[null,null,"device","update",{}]"#, update_response());

        assert!(matches!(
            link.handle_frame(&mut transport, &mut AlwaysApply, &frame)
                .unwrap(),
            Action::ApplyUpdate(_)
        ));
    }

    #[test]
    fn ignoring_an_update_reports_it_rather_than_going_quiet() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let mut handler = Decider(UpdateDecision::Ignore {
            reason: "on battery".into(),
        });

        let frame = format!(r#"[null,null,"device","update",{}]"#, update_response());
        let action = link
            .handle_frame(&mut transport, &mut handler, &frame)
            .unwrap();

        assert_eq!(action, Action::None);

        let sent = transport.last();
        assert_eq!(sent.event, "status_update");
        assert_eq!(sent.payload["status"], "ignored");
        assert_eq!(sent.payload["reason"], "on battery");
    }

    fn reschedule(delay_minutes: u32) -> Message {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let mut handler = Decider(UpdateDecision::Reschedule {
            delay_minutes,
            reason: "busy".into(),
        });

        let frame = format!(r#"[null,null,"device","update",{}]"#, update_response());
        link.handle_frame(&mut transport, &mut handler, &frame)
            .unwrap();

        transport.last()
    }

    #[test]
    fn rescheduling_sends_the_delay_in_minutes() {
        let sent = reschedule(15);

        assert_eq!(sent.event, "status_update");
        assert_eq!(sent.payload["status"], "rescheduled");
        // NervesHub reads `delay_for` in minutes, as nerves_hub_link sends it.
        // Milliseconds here would hold the device off for weeks.
        assert_eq!(sent.payload["delay_for"], 15);
        assert_eq!(sent.payload["reason"], "busy");
    }

    /// nerves_hub_link never asks for less than five minutes, and neither does
    /// this agent.
    #[test]
    fn a_reschedule_is_at_least_five_minutes() {
        for asked in [0, 1, 4] {
            let sent = reschedule(asked);
            assert_eq!(sent.payload["delay_for"], 5, "asked for {asked}");
        }

        assert_eq!(reschedule(5).payload["delay_for"], 5);
    }

    #[test]
    fn an_update_with_nothing_to_download_is_ignored() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();

        let frame = r#"[null,null,"device","update",{"update_available":false}]"#;

        assert_eq!(
            link.handle_frame(&mut transport, &mut AlwaysApply, frame)
                .unwrap(),
            Action::None
        );
    }

    #[test]
    fn a_channel_close_asks_for_a_reconnect() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();
        link.joined = true;

        let frame = r#"[null,null,"device","phx_close",{}]"#;

        assert_eq!(
            link.handle_frame(&mut transport, &mut AlwaysApply, frame)
                .unwrap(),
            Action::Reconnect
        );
        assert!(!link.joined());
    }

    #[test]
    fn progress_uses_the_tool_neutral_event() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        link.send_join(&mut transport, BootReport::default()).unwrap();
        link.send_progress(&mut transport, Stage::Downloading, 42)
            .unwrap();

        let sent = transport.last();
        assert_eq!(sent.event, "update_progress");
        assert_eq!(sent.payload["value"], 42);
        assert_eq!(sent.payload["stage"], "downloading");
    }

    #[test]
    fn unknown_events_are_ignored_rather_than_fatal() {
        let (mut link, mut transport) = (link(), FakeTransport::default());
        let frame = r#"[null,null,"device","something_new",{}]"#;

        assert_eq!(
            link.handle_frame(&mut transport, &mut AlwaysApply, frame)
                .unwrap(),
            Action::None
        );
    }

    /// Logging attached at 0.1.0, on the extensions channel joined as "7".
    fn batched_logging(mut link: Link) -> Link {
        use crate::extensions::Enabled;

        link.extensions = Extensions::new(Enabled::none().logging());
        link.extensions.on_invitation(&json!({"extensions": {"logging": ["0.1.0", "0.0.1"]}}));
        let _ = link.extensions.on_join_reply(&json!(["logging"]));
        link.extensions_join_ref = Some("7".into());
        link
    }

    fn some_lines() -> Vec<LogLine> {
        vec![
            LogLine::new("info", "one").meta("target", "app").with_time(1_790_000_000_000_000),
            LogLine::new("warning", "two, \"quoted\"").at("2026-10-20T00:00:00Z"),
        ]
    }

    /// The batch `some_lines` makes, built the way it used to be sent.
    fn the_old_batch(reference: Option<String>) -> Message {
        let payload = json!({"lines": [
            {"level": "info", "message": "one", "meta": {"target": "app", "time": "1790000000000000"}},
            {"level": "warning", "message": "two, \"quoted\"", "timestamp": "2026-10-20T00:00:00Z"},
        ]});
        Message::new(EXTENSIONS_TOPIC, "logging:send", payload).with_refs(Some("7".into()), reference)
    }

    // A batch is written from the lines rather than built as a `Value`, and
    // must come out exactly as the `Value` did, down to the order of the keys.
    #[test]
    fn a_log_batch_is_written_as_the_value_it_replaced() {
        let (mut link, mut transport) = (batched_logging(link()), FakeTransport::default());

        link.send_logs(&mut transport, &some_lines()).unwrap();

        let reference = transport.last().reference;
        assert!(reference.is_some());
        assert_eq!(transport.sent.last().unwrap(), &the_old_batch(reference).encode().unwrap());
    }

    #[test]
    fn a_msgpack_log_batch_is_written_as_the_value_it_replaced() {
        let (mut link, mut transport) = (batched_logging(msgpack_link()), BinaryTransport::default());

        link.send_logs(&mut transport, &some_lines()).unwrap();

        let sent = transport.sent.last().unwrap();
        let reference = Message::decode_msgpack(sent).unwrap().reference;
        assert_eq!(sent, &the_old_batch(reference).encode_msgpack().unwrap());
    }

    #[test]
    fn no_lines_send_nothing() {
        let (mut link, mut transport) = (batched_logging(link()), FakeTransport::default());

        link.send_logs(&mut transport, &[]).unwrap();

        assert!(transport.sent.is_empty());
    }
}
