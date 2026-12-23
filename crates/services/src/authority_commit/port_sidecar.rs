use super::*;

impl AuthorityCommitApplication {
    pub async fn commit_sidecar_control(
        &self,
        event: &Event,
        invitation: Option<arkret_models_collaboration::call_invitation::CallInvitationEnvelope>,
        mls_state: Option<coland_storage::MlsStateInstallation>,
        welcomes: Vec<coland_storage::VerifiedMlsWelcome>,
        original: Option<
            &(
                 dyn Fn(
                &arkret_wire::StreamCommit,
            ) -> ServiceResult<coland_storage::IdempotencyRecord>
                     + Sync
             ),
        >,
        guard: coland_storage::SelfProducerCommitGuard,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<arkret_wire::AuthoritySubmitResponseBody> {
        let stream = event
            .stream_ref()
            .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?;
        let previous = self
            .store()
            .held_stream_head_commit(&stream)
            .await?
            .ok_or_else(|| ServiceError::Conflict("private stream unavailable".into()))?;
        let committed_at = coland_storage::clamp_monotonic_committed_at(
            committed_at,
            Some(previous.committed_at),
        )?;
        let head = CommitStreamHead {
            stream_ref: stream,
            stream_position: previous.stream_position,
            commit_id: previous.commit_id,
        };
        let station_fact = guard
            .call_station_signer()
            .map(|_| guard.call_signer_fact(event, committed_at))
            .transpose()?;
        let fact = if station_fact.is_some()
            || matches!(
                &guard,
                coland_storage::SelfProducerCommitGuard::Agent { .. }
            ) {
            None
        } else {
            Some(
                self.store()
                    .prepare_account_device_signer_fact(event, committed_at)
                    .await?
                    .ok_or_else(|| {
                        ServiceError::Conflict(
                            "Sidecar owner device authorization unavailable".into(),
                        )
                    })?,
            )
        };
        let commit = sign_stream_position(
            event,
            0,
            &previous.authority_ref,
            Some(&head),
            verification_method,
            signing_key,
            committed_at,
            station_fact
                .or_else(|| fact.clone().map(Into::into))
                .as_ref(),
        )?;
        Ok(self
            .store()
            .commit_sidecar_control(
                event,
                &coland_storage::PrivatePosition {
                    invitation,
                    original: original.map(|f| f(&commit)).transpose()?,
                    mls_state,
                    welcomes,
                    recipient_queue_capacity: self.recipient_queue_capacity,
                    commit,
                    guard,
                    fact,
                },
            )
            .await?)
    }

    pub async fn commit_sidecar_ensure(
        &self,
        request: &arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry,
        guards: Vec<coland_storage::SelfProducerCommitGuard>,
        mut genesis: Option<coland_storage::MlsStateInstallation>,
        verification_method: DidUrl,
        signing_key: &SigningKey,
        committed_at: Timestamp,
    ) -> ServiceResult<Option<coland_storage::SidecarEnsureReceipt>> {
        let events = request.events();
        if events.len() != guards.len() {
            return Err(ServiceError::SchemaViolation(
                "Sidecar guards differ".into(),
            ));
        }
        let (authority, mut head, at) = if let Some(create) = &request.body.create_event {
            (
                arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                    create.event_id.clone(),
                ),
                None,
                committed_at,
            )
        } else {
            let stream = arkret_wire::StreamRef::Realm {
                realm_id: request
                    .target()
                    .map_err(|e| ServiceError::SchemaViolation(e.to_string()))?,
            };
            let prior = self
                .store()
                .held_stream_head_commit(&stream)
                .await?
                .ok_or_else(|| ServiceError::Conflict("private stream unavailable".into()))?;
            (
                prior.authority_ref,
                Some(CommitStreamHead {
                    stream_ref: stream,
                    stream_position: prior.stream_position,
                    commit_id: prior.commit_id,
                }),
                coland_storage::clamp_monotonic_committed_at(
                    committed_at,
                    Some(prior.committed_at),
                )?,
            )
        };
        let mut positions = Vec::with_capacity(events.len());
        for (event, guard) in events.into_iter().zip(guards) {
            let fact = self
                .store()
                .prepare_account_device_signer_fact(event, at)
                .await?
                .ok_or_else(|| {
                    ServiceError::Conflict("Sidecar owner device authorization unavailable".into())
                })?;
            let commit = sign_stream_position(
                event,
                0,
                &authority,
                head.as_ref(),
                verification_method.clone(),
                signing_key,
                at,
                Some(&fact.clone().into()),
            )?;
            head = Some(CommitStreamHead {
                stream_ref: commit.stream_ref.clone(),
                stream_position: commit.stream_position,
                commit_id: commit.commit_id.clone(),
            });
            positions.push(coland_storage::PrivatePosition {
                invitation: None,
                original: None,
                mls_state: if event.kind == arkret_wire::EventKind::MlsGenesis {
                    genesis.take()
                } else {
                    None
                },
                welcomes: Vec::new(),
                recipient_queue_capacity: self.recipient_queue_capacity,
                commit,
                guard,
                fact: Some(fact),
            });
        }
        Ok(self
            .store()
            .commit_sidecar_ensure(request, &positions)
            .await?)
    }

    pub async fn personal_keypackage_claim_allowed(
        &self,
        request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    ) -> ServiceResult<Option<bool>> {
        Ok(self
            .store()
            .personal_keypackage_claim_allowed(request)
            .await?)
    }

    pub async fn sidecar_participant_authority_cut(
        &self,
        realm_id: &arkret_wire::RealmId,
        sidecar_id: &arkret_wire::RealmId,
        controller: &arkret_wire::AccountId,
    ) -> ServiceResult<Option<arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut>>
    {
        Ok(self
            .store()
            .sidecar_participant_authority_cut(realm_id, sidecar_id, controller)
            .await?)
    }

    pub async fn sidecar_mls_authoring_is_current(
        &self,
        event: &arkret_wire::Event,
        actors: &std::collections::BTreeSet<arkret_wire::ActorId>,
        endpoints: &[(
            arkret_wire::AccountId,
            arkret_wire::EndpointId,
            arkret_wire::EventId,
        )],
    ) -> ServiceResult<bool> {
        Ok(self
            .store()
            .sidecar_mls_authoring_is_current(event, actors, endpoints)
            .await?)
    }

    /// Record a verified remote current authority of a Realm this Station
    pub async fn sidecar_views_for_controller(
        &self,
        controller: &arkret_wire::AccountId,
        realm: Option<&arkret_wire::RealmId>,
        device: &arkret_wire::DeviceId,
        sign: coland_storage::SidecarAudienceSigner<'_>,
    ) -> ServiceResult<Vec<arkret_models_collaboration::agent_operations::SidecarView>> {
        Ok(self
            .store()
            .sidecar_views_for_controller(controller, realm, device, sign)
            .await?)
    }

    pub async fn sidecar_access_cut(
        &self,
        realm: &arkret_wire::RealmId,
        sidecar: &arkret_wire::RealmId,
        controller: &arkret_wire::AccountId,
        device: &arkret_wire::DeviceId,
    ) -> ServiceResult<
        Option<(
            arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut,
            Vec<arkret_wire::DidCoreId>,
            Option<arkret_wire::MlsGroupValue>,
            bool,
        )>,
    > {
        Ok(self
            .store()
            .sidecar_access_cut(realm, sidecar, controller, device)
            .await?)
    }

    pub async fn freeze_owner_sidecar_window(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        request: &coland_storage::AccountRealmWindowRequest,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<Option<coland_storage::AccountRealmWindow>> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .freeze_owner_sidecar_window(reader, request, &sign)
            .await?)
    }

    pub async fn guard_owner_sidecar_frame(
        &self,
        publication: &coland_storage::OwnerSidecarWindowPublication,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        issuer: &arkret_wire::DidCoreId,
        entry: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
    ) -> ServiceResult<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
        Ok(self
            .store()
            .guard_owner_sidecar_frame(publication, reader, realm, issuer, entry)
            .await?)
    }

    pub async fn owner_sidecar_audience(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        stream: &arkret_wire::StreamRef,
        issuer: &arkret_wire::DidCoreId,
    ) -> ServiceResult<Option<arkret_models_collaboration::sidecar::SidecarAudienceUnsigned>> {
        Ok(self
            .store()
            .owner_sidecar_audience(reader, stream, issuer)
            .await?)
    }

    pub async fn owner_sidecar_visible_heads(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        issuer: &arkret_wire::DidCoreId,
        minimum: &[arkret_wire::CommitStreamHead],
    ) -> ServiceResult<Vec<arkret_wire::CommitStreamHead>> {
        Ok(self
            .store()
            .owner_sidecar_visible_heads(reader, realm, issuer, minimum)
            .await?)
    }

    pub async fn owner_sidecar_history_material(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        stream: &arkret_wire::StreamRef,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::RealmStateSnapshotMaterial> {
        Ok(self
            .store()
            .owner_sidecar_history_material(reader, stream, issuer)
            .await?)
    }

    pub async fn sidecar_admissions(
        &self,
        account: &arkret_wire::AccountId,
        known: &std::collections::BTreeMap<String, u64>,
    ) -> ServiceResult<
        Vec<arkret_models_collaboration::sync_frames::account_subscribe::SidecarAdmission>,
    > {
        Ok(self.store().sidecar_admissions(account, known).await?)
    }

    pub async fn private_sidecar_stream_listing(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::PrivateSidecarStreamListing> {
        Ok(self
            .store()
            .private_sidecar_stream_listing(reader, realm, issuer)
            .await?)
    }

    pub async fn private_sidecar_originals(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        events: &[arkret_wire::EventId],
        selectors: &[arkret_models_identity::SignerKeyQuerySelector],
        issuer: &arkret_wire::DidCoreId,
    ) -> ServiceResult<coland_storage::PrivateSidecarOriginalDelivery> {
        Ok(self
            .store()
            .private_sidecar_originals(reader, realm, events, selectors, issuer)
            .await?)
    }

    pub async fn owner_sidecar_history_head(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        stream: &arkret_wire::StreamRef,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        created_at: Timestamp,
    ) -> ServiceResult<coland_storage::OwnerSidecarSnapshotDelivery> {
        let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
            build_signed_realm_state_snapshot(
                material,
                verification_method.clone(),
                signing_key,
                created_at,
            )
            .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
        };
        Ok(self
            .store()
            .owner_sidecar_history_head(reader, realm, stream, &reader.account().station_id, &sign)
            .await?)
    }

    pub async fn owner_sidecar_history_by_ref(
        &self,
        reader: &coland_storage::OwnerSidecarHistoryReader,
        realm: &arkret_wire::RealmId,
        stream: &arkret_wire::StreamRef,
        id: &arkret_wire::RealmSnapshotId,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::OwnerSidecarSnapshotDelivery> {
        Ok(self
            .store()
            .owner_sidecar_history_by_ref(reader, realm, stream, id, issuer)
            .await?)
    }
}
