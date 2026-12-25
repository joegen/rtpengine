#!/usr/bin/perl

use strict;
use warnings;
use NGCP::Rtpengine::Test;
use NGCP::Rtpengine::AutoTest qw(:DEFAULT media_port);
use NGCP::Rtpclient::ICE;
use NGCP::Rtpclient::DTLS;
use NGCP::Rtpclient::SRTP;
use MIME::Base64;
use IO::Multiplex;
use IO::Select;
use IO::Socket;
use Socket qw(MSG_DONTWAIT);
use Test::More;
use Time::HiRes;

autotest_start(qw(--config-file=none -t -1 -i 203.0.113.1
		-n 2223 -c 12345 -f -L 7 -E -u 2222)) or die;

sub sdp {
	my ($address, $port, $payload, $direction, $extra_media) = @_;
	my $codec = $payload == 8 ? 'PCMA' : 'PCMU';
	my $ret = "v=0\r\no=- 1 1 IN IP4 $address\r\ns=rollback\r\n"
		. "c=IN IP4 $address\r\nt=0 0\r\nm=audio $port RTP/AVP $payload\r\n"
		. "a=rtpmap:$payload $codec/8000\r\na=$direction\r\n";
	$ret .= "m=video " . ($port + 2) . " RTP/AVP 96\r\n"
		. "a=rtpmap:96 VP8/90000\r\na=$direction\r\n" if $extra_media;
	return $ret;
}

sub rollback {
	my ($via_branch) = @_;
	my %req = ('call-id' => cid(), 'from-tag' => ft(), 'to-tag' => tt());
	$req{'via-branch'} = $via_branch if defined $via_branch;
	return rtpe_req('rollback', 'rollback state', \%req);
}

sub negotiated_tags {
	my ($state) = @_;
	# __fill_stream() refreshes ps->last_packet_us on each offer. Query exposes
	# that value, truncated to seconds, as both "last packet" and "last user
	# packet". It is liveness state rather than negotiated media state.
	# Whole-tag comparisons are safe only while no media has flowed: once packets
	# arrive, the per-media SSRC lists also contain traffic-derived statistics.
	# Such tests must compare only the negotiated fields they intend to restore.
	for my $tag (values %{$state->{tags}}) {
		for my $media (@{$tag->{medias}}) {
			for my $stream (@{$media->{streams}}) {
				delete $stream->{'last packet'};
				delete $stream->{'last user packet'};
			}
		}
	}
	return $state->{tags};
}

sub secure_sdp {
	my ($address, $port, $ufrag, $pwd, $key, $direction) = @_;
	return "v=0\r\no=- 2 2 IN IP4 $address\r\ns=rollback-secure\r\n"
		. "c=IN IP4 $address\r\nt=0 0\r\nm=audio $port RTP/SAVP 0\r\n"
		. "a=rtpmap:0 PCMU/8000\r\na=$direction\r\n"
		. "a=ice-ufrag:$ufrag\r\na=ice-pwd:$pwd\r\n"
		. "a=candidate:1 1 UDP 2130706431 $address $port typ host\r\n"
		. "a=candidate:1 2 UDP 2130706430 $address " . ($port + 1) . " typ host\r\n"
		. "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:$key\r\n";
}

sub dtls_sdp {
	my ($address, $port, $fingerprint, $tls_id, $setup) = @_;
	return "v=0\r\no=- 3 3 IN IP4 $address\r\ns=rollback-dtls\r\n"
		. "c=IN IP4 $address\r\nt=0 0\r\nm=audio $port UDP/TLS/RTP/SAVP 0\r\n"
		. "a=rtpmap:0 PCMU/8000\r\na=setup:$setup\r\n"
		. "a=fingerprint:sha-256 $fingerprint\r\na=tls-id:$tls_id\r\n";
}

sub secure_parameters {
	my ($sdp) = @_;
	my @parameters = $sdp =~ /^(a=(?:ice-ufrag|ice-pwd):.*|a=crypto:1 .*)$/mg;
	return \@parameters;
}

my ($rollback_dtls, $rollback_dtls_mux, $rollback_dtls_connected,
	@rollback_dtls_components);
my $rollback_dtls_output = sub {
	my ($component, $data) = @_;
	my ($socket, $port) = @{$rollback_dtls_components[$component]};
	snd($socket, $port, $data);
};

sub mux_input {
	my ($self, $mux, $fh, $input) = @_;
	my $peer = $mux->udp_peer($fh);
	$rollback_dtls->input($fh, $input, $peer);
	for my $component (@$rollback_dtls) {
		return unless $component->{_connected};
	}
	return if $rollback_dtls_connected;
	$rollback_dtls_connected = 1;
	pass('DTLS re-handshake succeeds with restored configuration');
	$mux->endloop();
}

sub consecutive_offer_rollback {
	my ($label) = @_;
	new_call;
	rtpe_req('offer', "$label initial offer", {
		'from-tag' => ft(), flags => ['track-state'],
		sdp => sdp('198.51.100.60', 10000, 0, 'sendrecv'),
	});
	rtpe_req('answer', "$label initial answer", {
		'from-tag' => ft(), 'to-tag' => tt(),
		sdp => sdp('198.51.100.61', 11000, 0, 'sendrecv'),
	});
	my $committed_state = rtpe_req('query', "$label committed state", {});

	my $first = rtpe_req('offer', "$label first pending offer", {
		'from-tag' => ft(), 'to-tag' => tt(),
		sdp => sdp('198.51.100.62', 10020, 8, 'sendonly'),
	});
	my $second = rtpe_req('offer', "$label second pending offer", {
		'from-tag' => ft(), 'to-tag' => tt(),
		sdp => sdp('198.51.100.63', 10030, 8, 'recvonly', 1),
	});
	my $rolled_back = rollback();
	is($rolled_back->{'rolled-back'}, 1, "$label rollback consumes the original snapshot");
	my $restored_state = rtpe_req('query', "$label restored state", {});
	is_deeply(negotiated_tags($restored_state), negotiated_tags($committed_state),
		"$label rollback restores the originally committed state");
}

new_call;
my $resp = rtpe_req('offer', 'tracked initial offer', {
	'from-tag' => ft(), flags => ['track-state'], supports => ['rollback'],
	sdp => sdp('198.51.100.10', 4000, 0, 'sendrecv'),
});
is_deeply($resp->{supported}, ['rollback'], 'rollback capability advertised');

$resp = rtpe_req('answer', 'tracked initial answer', {
	'from-tag' => ft(), 'to-tag' => tt(),
	sdp => sdp('198.51.100.20', 5000, 0, 'sendrecv'),
});
my $committed = rtpe_req('query', 'query committed state', {});

$resp = rtpe_req('offer', 'failed renegotiation', {
	'from-tag' => ft(), 'to-tag' => tt(),
	sdp => sdp('198.51.100.11', 4010, 8, 'sendonly', 1),
});
$resp = rollback();
is($resp->{'rolled-back'}, 1, 'pending checkpoint rolls back');
my $restored = rtpe_req('query', 'query restored state', {});
is_deeply(negotiated_tags($restored), negotiated_tags($committed),
	'query media state restored');
$resp = rollback();
is($resp->{'rolled-back'}, 0, 'repeated rollback is a no-op');

rtpe_req('offer', 'completed renegotiation offer', {
	'from-tag' => ft(), 'to-tag' => tt(),
	sdp => sdp('198.51.100.12', 4020, 8, 'sendrecv'),
});
$resp = rtpe_req('answer', 'completed renegotiation answer', {
	'from-tag' => ft(), 'to-tag' => tt(),
	sdp => sdp('198.51.100.22', 5020, 8, 'sendrecv'),
});
$resp = rollback(2);
is($resp->{'rolled-back'}, 0, 'completed exchange cannot be rolled back');

consecutive_offer_rollback('consecutive offers');

my ($subscription_a, $subscription_b, $subscription_sink) = new_call(
	[qw(198.51.100.80 12000)],
	[qw(198.51.100.80 12010)],
	[qw(198.51.100.80 12020)],
);
my $subscription_offer = rtpe_req('offer', 'subscription rollback initial offer', {
	'from-tag' => ft(), flags => ['track-state'],
	sdp => sdp('198.51.100.80', 12000, 0, 'sendrecv'),
});
my ($subscription_port_a) = $subscription_offer->{sdp} =~ /^m=audio (\d+)/m;
my $subscription_answer = rtpe_req('answer', 'subscription rollback initial answer', {
	'from-tag' => ft(), 'to-tag' => tt(),
	sdp => sdp('198.51.100.80', 12010, 0, 'sendrecv'),
});
my ($subscription_port_b) = $subscription_answer->{sdp} =~ /^m=audio (\d+)/m;
my $subscription = rtpe_req('subscribe request', 'subscription before rollback', {
	'from-tag' => ft(),
});
my ($subscription_port_sink) = $subscription->{sdp} =~ /^m=audio (\d+)/m;
ok($subscription_port_a && $subscription_port_b && $subscription_port_sink,
	'subscription relay ports captured');
rtpe_req('subscribe answer', 'subscription before rollback answer', {
	'from-tag' => $subscription->{'from-tag'},
	'to-tag' => $subscription->{'to-tag'},
	sdp => sdp('198.51.100.80', 12020, 0, 'recvonly'),
});
snd($subscription_a, $subscription_port_b,
	rtp(0, 5000, 8000, 0x7890, "\x55" x 160));
rcv($subscription_b, $subscription_port_a,
	rtpm(0, 5000, 8000, 0x7890, "\x55" x 160));
rcv($subscription_sink, $subscription_port_sink,
	rtpm(0, 5000, 8000, 0x7890, "\x55" x 160));
my $subscription_committed = rtpe_req('query', 'subscription committed state', {});
my $subscription_pending = rtpe_req('offer', 'subscription rejected renegotiation', {
	'from-tag' => ft(), 'to-tag' => tt(),
	sdp => sdp('198.51.100.81', 12030, 8, 'sendonly'),
});
my $subscription_rollback = rollback();
is($subscription_rollback->{'rolled-back'}, 1,
	'subscription call rolls back rejected renegotiation');
my $subscription_restored = rtpe_req('query', 'subscription restored state', {});
# Do not compare the complete query: it also has times, which go on.
for my $tag (keys %{$subscription_committed->{tags}}) {
	is_deeply($subscription_restored->{tags}{$tag}{subscriptions},
		$subscription_committed->{tags}{$tag}{subscriptions},
		"rollback preserves subscriptions for $tag");
	is_deeply($subscription_restored->{tags}{$tag}{subscribers},
		$subscription_committed->{tags}{$tag}{subscribers},
		"rollback preserves subscribers for $tag");
}
is_deeply($subscription_restored->{tags}{ft()}{medias}[0]{streams}[0]{endpoint},
	$subscription_committed->{tags}{ft()}{medias}[0]{streams}[0]{endpoint},
	'active subscription resolves to the restored source endpoint');
snd($subscription_a, $subscription_port_b,
	rtp(0, 5001, 8160, 0x7890, "\x66" x 160));
rcv($subscription_b, $subscription_port_a,
	rtpm(0, 5001, 8160, 0x7890, "\x66" x 160));
rcv($subscription_sink, $subscription_port_sink,
	rtpm(0, 5001, 8160, 0x7890, "\x66" x 160));

new_call;
rtpe_req('offer', 'untracked offer', {
	'from-tag' => ft(), sdp => sdp('198.51.100.30', 6000, 0, 'sendrecv'),
});
rtpe_req('answer', 'untracked answer', {
	'from-tag' => ft(), 'to-tag' => tt(),
	sdp => sdp('198.51.100.40', 7000, 0, 'sendrecv'),
});
$resp = rollback();
is($resp->{'rolled-back'}, 0, 'untracked call has no checkpoint');

my ($secure_sock) = new_call([qw(198.51.100.50 8000)]);
my $secure_offer = secure_sdp('198.51.100.50', 8000, 'oldUfrag',
	'oldPassword0123456789012', 'MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw', 'sendrecv');
$resp = rtpe_req('offer', 'tracked ICE and SDES offer', {
	'from-tag' => ft(), 'via-branch' => 'rollback-branch',
	flags => ['track-state'], sdp => $secure_offer,
});
my $secure_parameters = secure_parameters($resp->{sdp});
rtpe_req('answer', 'tracked ICE and SDES answer', {
	'from-tag' => ft(), 'to-tag' => tt(),
	sdp => secure_sdp('198.51.100.51', 9000, 'answerUfrag',
		'answerPassword0123456789', 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo5ODc2', 'sendrecv'),
});
rtpe_req('offer', 'ICE restart and SDES rekey', {
	'from-tag' => ft(), 'to-tag' => tt(), 'via-branch' => 'rollback-branch',
	sdp => secure_sdp('198.51.100.52', 8010, 'newUfrag',
		'newPassword0123456789012', 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIz', 'sendonly'),
});
my $branch_error = rtpe_raw_req({command => 'rollback', 'call-id' => cid(),
	'from-tag' => ft(), 'to-tag' => tt(), 'via-branch' => 'wrong-branch'});
like($branch_error, qr/Unknown dialogue/, 'incorrect via-branch does not select the dialogue');
$resp = rollback(2, 'rollback-branch');
is($resp->{'rolled-back'}, 1, 'ICE restart and SDES rekey roll back');
$resp = rtpe_req('offer', 'replay pre-restart ICE and SDES offer', {
	'from-tag' => ft(), 'to-tag' => tt(), 'via-branch' => 'rollback-branch', sdp => $secure_offer,
});
is_deeply(secure_parameters($resp->{sdp}), $secure_parameters,
	'local ICE credentials and SDES key are restored');
my ($secure_port) = $resp->{sdp} =~ /^m=audio (\d+)/m;
my ($local_ufrag) = $resp->{sdp} =~ /^a=ice-ufrag:(\S+)/m;
my ($local_pwd) = $resp->{sdp} =~ /^a=ice-pwd:(\S+)/m;
my @restored_check = rcv($secure_sock, -1,
	qr/^\x00\x01\x00.\x21\x12\xa4\x42(............)/s);
snd($secure_sock, $secure_port, NGCP::Rtpclient::ICE::stun_succ(
	$secure_port, $restored_check[2], 'oldPassword0123456789012'));
while (1) {
	my $discard = '';
	last unless defined $secure_sock->recv($discard, 65535, MSG_DONTWAIT);
}
my ($stun_packet) = NGCP::Rtpclient::ICE::stun_req(0, 65527, 1,
	'oldUfrag', $local_ufrag, $local_pwd);
snd($secure_sock, $secure_port, $stun_packet);
rcv($secure_sock, -1, qr/^\x01\x01\x00.\x21\x12\xa4\x42/s);
pass('restored ICE credentials authenticate a connectivity check');
rollback(2, 'rollback-branch');

my ($dtls_sock) = new_call([qw(198.51.100.55 9500)]);
$rollback_dtls_mux = IO::Multiplex->new();
$rollback_dtls_mux->set_callback_object(__PACKAGE__);
$rollback_dtls = NGCP::Rtpclient::DTLS::Group->new($rollback_dtls_mux,
	$rollback_dtls_output, [[$dtls_sock]]);
my $original_fingerprint = $rollback_dtls->[0]->fingerprint();
my $original_dtls_offer = dtls_sdp('198.51.100.55', 9500, $original_fingerprint,
	'rollback-original', 'passive');
rtpe_req('offer', 'tracked DTLS offer', {
	'from-tag' => ft(), flags => ['track-state'], SDES => 'off',
	sdp => $original_dtls_offer,
});
my $dtls_answer = rtpe_req('answer', 'tracked DTLS answer', {
	'from-tag' => ft(), 'to-tag' => tt(), SDES => 'off',
	sdp => dtls_sdp('198.51.100.56', 9510, join(':', ('BB') x 32),
		'rollback-answer', 'active'),
});
my ($restored_dtls_port) = $dtls_answer->{sdp} =~ /^m=audio (\d+)/m;
ok($restored_dtls_port, 'committed DTLS relay port captured');
rtpe_req('offer', 'DTLS fingerprint and role change later rejected', {
	'from-tag' => ft(), 'to-tag' => tt(), SDES => 'off',
	sdp => dtls_sdp('198.51.100.55', 9500, join(':', ('AA') x 32),
		'rollback-rejected', 'active'),
});
my $dtls_rollback = rollback(2);
is($dtls_rollback->{'rolled-back'}, 1, 'DTLS configuration rolls back');
$rollback_dtls_mux->add($dtls_sock);
@rollback_dtls_components = ([$dtls_sock, $restored_dtls_port]);
$rollback_dtls->accept();
$rollback_dtls_mux->loop();
rtpe_req('delete', 'delete DTLS rollback call', {
	'from-tag' => ft(), 'to-tag' => tt(),
});

new_call;
my $fork_from = ft();
my $fork_a = 'fork-a-' . tt();
my $fork_b = 'fork-b-' . tt();
rtpe_req('offer', 'fork A initial offer', {
	'from-tag' => $fork_from, 'via-branch' => 'fork-a', flags => ['track-state'],
	sdp => sdp('198.51.100.60', 10000, 0, 'sendrecv'),
});
rtpe_req('answer', 'fork A initial answer', {
	'from-tag' => $fork_from, 'to-tag' => $fork_a, 'via-branch' => 'fork-a',
	sdp => sdp('198.51.100.61', 10010, 0, 'sendrecv'),
});
rtpe_req('offer', 'fork B initial offer', {
	'from-tag' => $fork_from, 'via-branch' => 'fork-b', flags => ['track-state'],
	sdp => sdp('198.51.100.62', 10020, 0, 'sendrecv'),
});
rtpe_req('answer', 'fork B initial answer', {
	'from-tag' => $fork_from, 'to-tag' => $fork_b, 'via-branch' => 'fork-b',
	sdp => sdp('198.51.100.63', 10030, 0, 'sendrecv'),
});
my $fork_a_offer = rtpe_req('offer', 'fork A rejected renegotiation', {
	'from-tag' => $fork_from, 'to-tag' => $fork_a, 'via-branch' => 'fork-a',
	sdp => sdp('198.51.100.64', 10040, 8, 'sendonly'),
});
my $fork_b_offer = rtpe_req('offer', 'fork B rejected renegotiation', {
	'from-tag' => $fork_from, 'to-tag' => $fork_b, 'via-branch' => 'fork-b',
	sdp => sdp('198.51.100.65', 10050, 8, 'recvonly'),
});
my $fork_error = rtpe_raw_req({command => 'rollback', 'call-id' => cid(),
	'from-tag' => $fork_from, 'to-tag' => $fork_b, 'via-branch' => 'fork-a'});
like($fork_error, qr/Unknown dialogue/, 'branch and to-tag must identify the same fork');
my $fork_a_rollback = rtpe_req('rollback', 'rollback fork A', {
	'from-tag' => $fork_from, 'to-tag' => $fork_a, 'via-branch' => 'fork-a',
});
is($fork_a_rollback->{'rolled-back'}, 1, 'fork A rolls back independently');
my $fork_a_repeat = rtpe_req('rollback', 'repeat rollback fork A', {
	'from-tag' => $fork_from, 'to-tag' => $fork_a, 'via-branch' => 'fork-a',
});
is($fork_a_repeat->{'rolled-back'}, 0, 'fork A checkpoint was consumed');
my $fork_committed = rtpe_req('query', 'fork state before second rollback', {});
my $fork_b_rollback = rtpe_req('rollback', 'rollback fork B', {
	'from-tag' => $fork_from, 'to-tag' => $fork_b, 'via-branch' => 'fork-b',
});
is($fork_b_rollback->{'rolled-back'}, 1, 'fork B checkpoint remains pending');
# The caller monologue is shared between branches. Rolling back the second one
# must not reinstate what rolling back the first one undid.
my $fork_after = rtpe_req('query', 'fork state after both rollbacks', {});
is_deeply($fork_after->{tags}{$fork_from}{medias},
	$fork_committed->{tags}{$fork_from}{medias},
	'rolling back the second fork leaves the caller alone');

new_call;
rtpe_req('offer', 'stress initial offer', {
	'from-tag' => ft(), flags => ['track-state'],
	sdp => sdp('198.51.100.70', 11000, 0, 'sendrecv'),
});
rtpe_req('answer', 'stress initial answer', {
	'from-tag' => ft(), 'to-tag' => tt(),
	sdp => sdp('198.51.100.71', 11010, 0, 'sendrecv'),
});
for my $iteration (1 .. 10) {
	rtpe_req('offer', "stress offer $iteration", {
		'from-tag' => ft(), 'to-tag' => tt(),
		sdp => sdp('198.51.100.72', 11020 + $iteration * 2,
			$iteration % 2 ? 8 : 0, $iteration % 2 ? 'sendonly' : 'recvonly'),
	});
	my $rolled_back = rollback();
	is($rolled_back->{'rolled-back'}, 1, "stress rollback $iteration consumes checkpoint");
}
my $pending_delete = rtpe_req('offer', 'leave checkpoint pending for delete', {
	'from-tag' => ft(), 'to-tag' => tt(),
	sdp => sdp('198.51.100.73', 11100, 8, 'sendonly'),
});
rtpe_req('delete', 'delete call after repeated rollbacks', {
	'from-tag' => ft(), 'to-tag' => tt(),
});

my $error = rtpe_raw_req({command => 'rollback', 'call-id' => 'unknown-call',
	'from-tag' => 'from', 'to-tag' => 'to'});
like($error, qr/Unknown call-id/, 'unknown call is an error');
$error = rtpe_raw_req({command => 'rollback', 'call-id' => cid(),
	'from-tag' => 'unknown-tag', 'to-tag' => tt()});
like($error, qr/Unknown dialogue/, 'unknown dialogue is an error');

# --- a merged call must not claim to have rolled back ---
#
# call_merge() renumbers every unique id, and a snapshot is keyed on them, so a
# checkpoint taken before the merge no longer describes anything. It is dropped,
# and rollback says so rather than reporting a success that restored nothing.
new_call;
my $mg_cid = cid();
my $mg_ft = ft();
my $mg_tt = tt();
rtpe_req('offer', 'merge: tracked offer', {
	'from-tag' => $mg_ft, flags => ['track-state'],
	sdp => sdp('198.51.100.120', 17000, 0, 'sendrecv'),
});
rtpe_req('answer', 'merge: answer', {
	'from-tag' => $mg_ft, 'to-tag' => $mg_tt,
	sdp => sdp('198.51.100.121', 17010, 0, 'sendrecv'),
});
rtpe_req('offer', 'merge: rejected offer', {
	'from-tag' => $mg_ft, 'to-tag' => $mg_tt,
	sdp => sdp('198.51.100.122', 17020, 8, 'sendonly'),
});

new_call;
rtpe_req('offer', 'merge: other call offer', {
	'from-tag' => ft(), sdp => sdp('198.51.100.123', 17030, 0, 'sendrecv'),
});
rtpe_req('answer', 'merge: other call answer', {
	'from-tag' => ft(), 'to-tag' => tt(),
	sdp => sdp('198.51.100.124', 17040, 0, 'sendrecv'),
});

# the first call listed survives, so the tracked one is the side being renumbered
rtpe_req('mesh', 'merge the two calls', {
	flags => [],
	calls => [cid(), $mg_cid],
	tags => [
		{ from => $mg_ft, to => [$mg_tt] },
		{ from => $mg_tt, to => [$mg_ft] },
	],
});
my $mg_resp = rtpe_raw_req({command => 'rollback', 'call-id' => $mg_cid,
	'from-tag' => $mg_ft, 'to-tag' => $mg_tt});
ok(ref($mg_resp) ne 'HASH' || !$mg_resp->{'rolled-back'},
	'a merged call does not report a rollback it did not perform');

# --- both sides of a dialogue are checkpointed together ---
#
# A monologue is shared between forked branches, so one side can already hold a
# checkpoint while the other has never been tracked. Both are taken together, or
# a rollback restores half a dialogue and still reports success.
new_call;
my $sym_from = ft();
my $sym_a = 'sym-a-' . tt();
my $sym_b = 'sym-b-' . tt();
rtpe_req('offer', 'symmetry: branch A tracked offer', {
	'from-tag' => $sym_from, 'via-branch' => 'sym-a', flags => ['track-state'],
	sdp => sdp('198.51.100.130', 18000, 0, 'sendrecv'),
});
rtpe_req('answer', 'symmetry: branch A answer', {
	'from-tag' => $sym_from, 'to-tag' => $sym_a, 'via-branch' => 'sym-a',
	sdp => sdp('198.51.100.131', 18010, 0, 'sendrecv'),
});
# branch B never asks for tracking, but shares the caller monologue with A
rtpe_req('offer', 'symmetry: branch B untracked offer', {
	'from-tag' => $sym_from, 'via-branch' => 'sym-b',
	sdp => sdp('198.51.100.132', 18020, 0, 'sendrecv'),
});
rtpe_req('answer', 'symmetry: branch B answer', {
	'from-tag' => $sym_from, 'to-tag' => $sym_b, 'via-branch' => 'sym-b',
	sdp => sdp('198.51.100.133', 18030, 0, 'sendrecv'),
});
my $sym_committed = rtpe_req('query', 'symmetry: committed state', {});
rtpe_req('offer', 'symmetry: branch B rejected offer', {
	'from-tag' => $sym_from, 'to-tag' => $sym_b, 'via-branch' => 'sym-b',
	sdp => sdp('198.51.100.134', 18040, 8, 'sendonly'),
});
my $sym_rollback = rtpe_req('rollback', 'symmetry: rollback branch B', {
	'from-tag' => $sym_from, 'to-tag' => $sym_b, 'via-branch' => 'sym-b',
});
my $sym_restored = rtpe_req('query', 'symmetry: restored state', {});
is_deeply($sym_restored->{tags}{$sym_b}{medias},
	$sym_committed->{tags}{$sym_b}{medias},
	'the far side is restored, not just the shared caller');

# --- o= versioning survives a rollback ---
#
# A rejected offer was still sent, so it stays the previous SDP (RFC 3264 8,
# RFC 6337 5.2.5): the next offer with a different body gets its version plus
# one and never its version again; an identical re-offer keeps the version.
sub origin_version {
	my ($sdp) = @_;
	my ($v) = $sdp =~ /^o=\S+ \S+ (\d+) /m;
	return $v;
}
new_call;
my @version_flags = (replace => ['origin-full', 'SDP-version']);
rtpe_req('offer', 'version: initial offer', {
	'from-tag' => ft(), flags => ['track-state'], @version_flags,
	sdp => sdp('198.51.100.140', 19000, 0, 'sendrecv'),
});
rtpe_req('answer', 'version: initial answer', {
	'from-tag' => ft(), 'to-tag' => tt(), @version_flags,
	sdp => sdp('198.51.100.141', 19010, 0, 'sendrecv'),
});
my $ver_rejected = rtpe_req('offer', 'version: rejected offer', {
	'from-tag' => ft(), 'to-tag' => tt(), @version_flags,
	sdp => sdp('198.51.100.140', 19000, 8, 'sendrecv'),
});
is(rollback()->{'rolled-back'}, 1, 'version: rejected offer rolled back');
my $ver_next = rtpe_req('offer', 'version: next different offer', {
	'from-tag' => ft(), 'to-tag' => tt(), @version_flags,
	sdp => sdp('198.51.100.140', 19000, 0, 'sendonly'),
});
is(origin_version($ver_next->{sdp}), origin_version($ver_rejected->{sdp}) + 1,
	'a different SDP after a rollback gets a new version');
is(rollback()->{'rolled-back'}, 1, 'version: second offer rolled back');
my $ver_same = rtpe_req('offer', 'version: identical re-offer', {
	'from-tag' => ft(), 'to-tag' => tt(), @version_flags,
	sdp => sdp('198.51.100.140', 19000, 0, 'sendonly'),
});
is(origin_version($ver_same->{sdp}), origin_version($ver_next->{sdp}),
	'an identical SDP after a rollback keeps its version');

# --- the sound after a rollback ---
#
# In a transcoded call the rollback has to give both sides their own format
# back. The sound is checked by payload type and content: packets that are only
# counted look fine even when they carry the other side's format.
sub audio_sdp {
	my ($address, $port, $version, $direction, $formats, @attributes) = @_;
	my @types = map { /^(\d+)/ } @$formats;
	return "v=0\r\no=- 1 $version IN IP4 $address\r\ns=rollback-audio\r\n"
		. "c=IN IP4 $address\r\nt=0 0\r\nm=audio $port RTP/AVP @types\r\n"
		. join('', map { "a=rtpmap:$_\r\n" } @$formats)
		. join('', map { "a=$_\r\n" } @attributes, $direction);
}

sub phone_sdp {
	my ($phone, $port, $version, $direction) = @_;
	my $sdp = audio_sdp($phone->{address}, $port, $version, $direction, $phone->{formats},
		@{$phone->{attributes} // []});
	$sdp =~ s{RTP/AVP}{$phone->{protocol}} if $phone->{protocol};
	return $sdp;
}

sub rolled_back {
	my ($name, $from_tag, $to_tag) = @_;
	is(rtpe_req('rollback', "$name: rollback", {
		'from-tag' => $from_tag, 'to-tag' => $to_tag,
	})->{'rolled-back'}, 1, "$name: rolled back");
}

# a phone: its socket, the port it sends to and the RTP stream that it sends; the
# payload can be a list that is repeated
sub phone {
	my ($socket, $type, $step, $payload, $ssrc) = @_;
	return { socket => $socket, type => $type, step => $step, payload => $payload,
		ssrc => $ssrc, seq => 1000, ts => 50000 };
}

sub speak {
	my ($phone, %packet) = @_;
	$phone->{seq}++;
	$phone->{ts} += $phone->{step};
	my $payload = $packet{payload} // $phone->{payload};
	$payload = $payload->[$phone->{seq} % @$payload] if ref($payload);
	my $packet = rtp(($packet{type} // $phone->{type}) | ($packet{marker} ? 0x80 : 0),
		$phone->{seq} & 0xffff, ($packet{ts} // $phone->{ts}) & 0xffffffff, $phone->{ssrc},
		$payload);
	$packet = srtp_encrypt($phone->{sends_with}, $phone->{seq}, $packet) if $phone->{sends_with};
	snd($phone->{socket}, $phone->{port}, $packet);
}

my $srtp_suite = 'AES_CM_128_HMAC_SHA1_80';
my $sdes_key = encode_base64('1234567890' x 3, '');

sub sdes_key_of {
	my ($sdp, $suite) = @_;
	$suite //= $srtp_suite;
	my ($key) = $sdp =~ /^a=crypto:\d+ $suite inline:([^|\s]+)/m;
	return $key;
}

sub srtp_context {
	my ($key, $suite) = @_;
	my %context = (suite => $NGCP::Rtpclient::SRTP::crypto_suites{$suite // $srtp_suite});
	my @master = NGCP::Rtpclient::SRTP::decode_inline_base64($key, $context{suite});
	@context{qw(key auth salt)} = NGCP::Rtpclient::SRTP::gen_rtp_session_keys(@master);
	@context{qw(rtcp_key rtcp_auth rtcp_salt)}
		= NGCP::Rtpclient::SRTP::gen_rtcp_session_keys(@master);
	return \%context;
}

# the module counts the rollover up by itself when it sees sequence number 0
sub srtp_rollover {
	my ($index) = @_;
	return ($index >> 16) - (($index & 0xffff) ? 0 : 1);
}

sub srtp_encrypt {
	my ($context, $index, $packet) = @_;
	my ($encrypted) = NGCP::Rtpclient::SRTP::encrypt_rtp($context->{suite},
		@$context{qw(key salt auth)}, srtp_rollover($index), '', 0, 0, 0, $packet);
	return $encrypted;
}

# Takes a packet as a phone does (RFC 3711 3.3.1 and 3.3.2): the rollover count
# is estimated from the highest index so far, the tag has to fit, and a packet
# that is older than the replay window or was seen before is refused.
sub srtp_decrypt {
	my ($context, $packet) = @_;
	my $seq = unpack('x2 n', $packet);
	my $highest = $context->{highest} // $seq;
	my $index = ($highest & ~0xffff) | $seq;
	$index += 0x10000 if $index < $highest - 0x8000;
	$index -= 0x10000 if $index > $highest + 0x8000 && $index >= 0x10000;
	my ($plain, undef, $tag, $hmac) = NGCP::Rtpclient::SRTP::decrypt_rtp($context->{suite},
		@$context{qw(key salt auth)}, srtp_rollover($index), $packet);
	return if $tag ne substr($hmac, 0, length($tag));
	return if $index <= $highest - 64 || $context->{seen}{$index}++;
	$context->{highest} = $index if !defined($context->{highest}) || $index > $highest;
	return $plain;
}

sub srtcp_encrypt {
	my ($context, $index, $packet) = @_;
	my ($encrypted) = NGCP::Rtpclient::SRTP::encrypt_rtcp($context->{suite},
		@$context{qw(rtcp_key rtcp_salt rtcp_auth)}, $index, '', 0, 0, $packet);
	return $encrypted;
}

# the index of a packet, if its tag fits
sub srtcp_index {
	my ($context, $packet) = @_;
	my (undef, $index, $tag, $hmac) = NGCP::Rtpclient::SRTP::decrypt_rtcp($context->{suite},
		@$context{qw(rtcp_key rtcp_salt rtcp_auth)}, $packet);
	return $tag eq substr($hmac, 0, length($tag)) ? $index : ();
}

sub hear {
	my ($phone, $timeout) = @_;
	my @heard;
	my $select = IO::Select->new($phone->{socket});
	while ($select->can_read($timeout)) {
		my $packet = '';
		defined($phone->{socket}->recv($packet, 65535, MSG_DONTWAIT)) or last;
		my (undef, $type, $seq, $ts, $ssrc, $payload) = unpack('CCnNN a*', $packet);
		my $refused = 0;
		if ($phone->{hears_with}) {
			my $plain = srtp_decrypt($phone->{hears_with}, $packet);
			$refused = !defined($plain);
			$payload = substr($plain, 12) unless $refused;
		}
		push @heard, { type => $type & 0x7f, seq => $seq, ts => $ts, ssrc => $ssrc,
			payload => $payload, refused => $refused };
	}
	return @heard;
}

# the phones speak at the same time; returns what each of them heard
sub talk {
	my ($count, @phones) = @_;
	my @heard = map { [] } @phones;
	for my $tick (1 .. $count) {
		for my $phone (@phones) {
			speak($phone) if $phone->{port} && !$phone->{mute}
				&& $tick % ($phone->{every} // 1) == 0;
		}
		Time::HiRes::sleep(0.02);
		push @{$heard[$_]}, hear($phones[$_], 0) for 0 .. $#phones;
	}
	push @{$heard[$_]}, hear($phones[$_], 0.15) for 0 .. $#phones;
	return @heard;
}

sub types {
	my ($heard) = @_;
	my %types;
	$types{$_->{type}}++ for @$heard;
	return \%types;
}

# all packets have the wanted type, and the last one carries the wanted sound
sub sounds_like {
	my ($heard, $count, $type, $payload, $name) = @_;
	is_deeply(types($heard), { $type => $count }, "$name: $count packets of type $type");
	is(unpack('H*', @$heard ? $heard->[-1]{payload} : ''), unpack('H*', $payload),
		"$name: the other side's voice") if defined $payload;
}

# Where the counts of a stream do not go on. Packets may be missing: then the
# sequence number shows the gap, and the timestamp of a transcoded stream goes on
# by one packet at least (a plain loss without any offer looks the same).
sub jumps {
	my ($heard, $step) = @_;
	my @jumps;
	for my $i (1 .. $#$heard) {
		my ($last, $this) = @$heard[$i - 1, $i];
		my $seq = ($this->{seq} - $last->{seq}) & 0xffff;
		my $ts = ($this->{ts} - $last->{ts}) & 0xffffffff;
		push @jumps, "packet $i: type $last->{type} to $this->{type}, seq +$seq, ts +$ts"
				. ($this->{ssrc} != $last->{ssrc} ? ', new SSRC' : '')
			if $seq == 0 || $seq >= 0x8000 || $ts < $step || $ts > $seq * $step || $ts % $step
				|| $this->{ssrc} != $last->{ssrc};
	}
	return \@jumps;
}

# Writes down the jumps at the offer and at the rollback, and where the payload type
# changes. While the offer is open another format can have another step.
sub note_jumps {
	my ($name, $step, $before, $open, $after) = @_;
	my %border = map { $_ => 1 } scalar(@$before), @$before + @$open;
	my @jumps = grep {
		my ($packet, $last, $this) = /^packet (\d+): type (\d+) to (\d+),/;
		$border{$packet} || $last != $this;
	} @{jumps([@$before, @$open, @$after], $step)};
	note("$name: " . (join('; ', @jumps) || 'no jump'));
}

sub ulaw {
	my ($sample) = @_;
	my $sign = $sample < 0 ? 0x80 : 0;
	$sample = abs(int($sample)) + 132;
	my $exponent = 7;
	$exponent-- while $exponent > 0 && !($sample & (0x80 << $exponent));
	return chr(~($sign | $exponent << 4 | ($sample >> ($exponent + 3) & 15)) & 0xff);
}

sub alaw {
	my ($sample) = @_;
	my $sign = $sample < 0 ? 0 : 0x80;
	$sample = abs(int($sample)) >> 4;
	my $exponent = $sample > 15 ? 1 : 0;
	while ($sample > 31) {
		$sample >>= 1;
		$exponent++;
	}
	return chr(($sign | $exponent << 4 | ($sample & 15)) ^ 0x55);
}

# 440 Hz, which is no key press; five packets, so that the tone goes on when they are
# repeated
sub tone {
	my ($encode, $length) = @_;
	return [map {
		my $start = $_ * $length;
		join('', map { $encode->(8000 * sin(2 * 3.14159265 * 440 * $_ / 8000)) }
			$start .. $start + $length - 1);
	} 0 .. 4];
}

# a packet of PCMU or PCMA with sound: silence and faint noise do not count
sub is_loud {
	my ($packet) = @_;
	my $inverted = $packet->{type} == 8 ? 0x55 : 0xff;
	return scalar(grep { (($_ ^ $inverted) & 0x7f) >= 0x30 } unpack('C*', $packet->{payload}));
}

# A format that cannot be compared byte for byte: the phone sends back what it has
# heard, and the other one, with PCMU or PCMA, has to hear the sound again.
sub sound_comes_back {
	my ($name, $heard, $phone, $other) = @_;
	my @back;
	for my $packet (grep { !$_->{refused} } @$heard) {
		speak($phone, payload => $packet->{payload});
		Time::HiRes::sleep(0.02);
		push @back, hear($other, 0);
	}
	push @back, hear($other, 0.15);
	my $loud = grep { is_loud($_) } @back;
	ok($loud >= 10 && $loud * 2 >= @back, "$name: the sound comes back")
		or diag("$loud of " . @back . ' packets are loud');
}

my @PCMU = ('0 PCMU/8000');
my @PCMA = ('8 PCMA/8000');
my %to_pcma = (codec => { mask => ['PCMU'], transcode => ['PCMA'] });
my %to_pcmu = (codec => { mask => ['PCMA'], transcode => ['PCMU'] });
# the same sound in both formats
my ($voice_a, $voice_a_pcma) = ("\x55" x 160, "\x73" x 160);
my ($voice_b, $voice_b_pcmu) = ("\x66" x 160, "\x4a" x 160);
my $audio_port = 20000;

# offer and answer between two phones, each with its formats, flags and attributes
sub agreed_call {
	my ($name, $a, $b) = @_;
	$audio_port += 20;
	@$a{qw(address rtp_port)} = ('198.51.100.150', $audio_port);
	@$b{qw(address rtp_port)} = ('198.51.100.151', $audio_port + 2);
	($a->{socket}, $b->{socket}, $a->{moved}, $b->{moved}) = new_call(
		[$a->{address}, $audio_port], [$b->{address}, $audio_port + 2],
		[$a->{address}, $audio_port + 4], [$b->{address}, $audio_port + 6]);
	my $offer = rtpe_req('offer', "$name: offer", {
		'from-tag' => ft(), flags => ['track-state'], %{$a->{flags}},
		sdp => phone_sdp($a, $a->{rtp_port}, 1, 'sendrecv'),
	});
	my $answer = rtpe_req('answer', "$name: answer", {
		'from-tag' => ft(), 'to-tag' => tt(),
		sdp => phone_sdp($b, $b->{rtp_port}, 1, 'sendrecv'),
	});
	for ([$a, $answer], [$b, $offer]) {
		my ($phone, $response) = @$_;
		$phone->{port} = media_port($response);
		my $key = sdes_key_of($response->{sdp}, $phone->{suite});
		$phone->{hears_with} = srtp_context($key, $phone->{suite}) if $key;
	}
	return ($a, $b);
}

# PCMU at the caller, PCMA at the called side
sub transcoded_call {
	my ($name) = @_;
	my $a = phone(undef, 0, 160, $voice_a, 0x1111);
	my $b = phone(undef, 8, 160, $voice_b, 0x2222);
	@$a{qw(formats flags)} = (\@PCMU, \%to_pcma);
	@$b{qw(formats flags)} = (\@PCMA, \%to_pcmu);
	return agreed_call($name, $a, $b);
}

# the voice of the other side in the own format: translated (PCMU at A, PCMA at B) or not
# (PCMU); with SRTP the phone also has to accept every packet
sub secure_sound_right {
	my ($name, $transcoded, $a, $b) = @_;
	my ($to_a, $to_b) = talk(20, $a, $b);
	is(scalar(grep { $_->{refused} } @$to_a, @$to_b), 0, "$name: the phone accepts all packets");
	sounds_like($to_a, 20, 0, $transcoded ? $voice_b_pcmu : $voice_b, "$name: A");
	sounds_like($to_b, 20, $transcoded ? 8 : 0, $transcoded ? $voice_a_pcma : $voice_a,
		"$name: B");
}

sub both_sound_right {
	my ($name, @phones) = @_;
	secure_sound_right($name, 1, @phones);
}

# the phone that asks and the other one, then their tags
sub asker {
	my ($asked_by, $a, $b) = @_;
	return $asked_by eq 'A' ? ($a, $b, ft(), tt()) : ($b, $a, tt(), ft());
}

# a refused change that is asked by one side, and the same one accepted
sub change_offer {
	my ($name, $change, $asker, $asker_tag, $other_tag, $version) = @_;
	my $port = $asker->{rtp_port} + ($change eq 'move' ? 4 : 0);
	return rtpe_req('offer', "$name: offer", {
		'from-tag' => $asker_tag, 'to-tag' => $other_tag, flags => ['track-state'],
		%{$asker->{flags}},
		sdp => phone_sdp($asker, $port, $version, $change eq 'hold' ? 'sendonly' : 'sendrecv'),
	});
}

for my $asked_by ('A', 'B') {
	for my $change ('refresh', 'hold', 'move') {
		my $name = "transcoded, $change by $asked_by";
		my ($a, $b) = transcoded_call($name);
		both_sound_right("$name, before", $a, $b);
		my ($asker, $other, $asker_tag, $other_tag) = asker($asked_by, $a, $b);

		change_offer("$name, refused", $change, $asker, $asker_tag, $other_tag, 2);
		rolled_back($name, $asker_tag, $other_tag);
		both_sound_right("$name, after the rollback", $a, $b);

		# the phone asks again, for example after a 407
		$other->{port} = media_port(change_offer("$name, accepted", $change, $asker,
			$asker_tag, $other_tag, 3));
		$asker->{port} = media_port(rtpe_req('answer', "$name, accepted: answer", {
			'from-tag' => $asker_tag, 'to-tag' => $other_tag,
			sdp => audio_sdp($other->{address}, $other->{rtp_port}, 2,
				$change eq 'hold' ? 'recvonly' : 'sendrecv', $other->{formats}),
		}));
		$asker->{socket} = $asker->{moved} if $change eq 'move';
		$other->{mute} = 1 if $change eq 'hold';
		my ($to_a, $to_b) = talk(20, $a, $b);
		sounds_like($to_a, 20, 0, $voice_b_pcmu, "$name, accepted: A")
			unless $change eq 'hold' && $asked_by eq 'A';
		sounds_like($to_b, 20, 8, $voice_a_pcma, "$name, accepted: B")
			unless $change eq 'hold' && $asked_by eq 'B';
	}
}

# --- the refused offer lists only another format ---
{
	my $name = 'refused offer with only G722';
	my ($a, $b) = transcoded_call($name);
	my @before = talk(20, $a, $b);
	rtpe_req('offer', "$name: offer", {
		'from-tag' => ft(), 'to-tag' => tt(), flags => ['track-state'],
		codec => { mask => ['G722'], transcode => ['PCMA'] },
		sdp => audio_sdp($a->{address}, $a->{rtp_port}, 2, 'sendrecv', ['9 G722/8000']),
	});
	my @open = talk(10, $a, $b);
	is(rollback()->{'rolled-back'}, 1, "$name: rolled back");
	my @after = talk(20, $a, $b);
	sounds_like($after[0], 20, 0, $voice_b_pcmu, "$name: A");
	sounds_like($after[1], 20, 8, $voice_a_pcma, "$name: B");
	for my $side (0, 1) {
		note_jumps("$name: toward " . ('A', 'B')[$side], 160, $before[$side], $open[$side],
			$after[$side]);
	}
}

# --- a third party that listens in its own format ---
{
	my $name = 'transcoded with a listener';
	my ($a, $b) = transcoded_call($name);
	my $sock_c = IO::Socket::IP->new(Type => &SOCK_DGRAM, Proto => 'udp',
		LocalHost => '198.51.100.152', LocalPort => $audio_port + 8) or die;
	my $c = phone($sock_c, 9, 160, '', 0x3333);
	rtpe_req('subscribe request', "$name: subscribe", {
		'from-tag' => ft(), 'to-tag' => 'rollback-listener',
		codec => { mask => ['all'], transcode => ['G722'] },
	});
	rtpe_req('subscribe answer', "$name: subscribe answer", {
		'to-tag' => 'rollback-listener', flags => ['allow transcoding'],
		sdp => audio_sdp('198.51.100.152', $audio_port + 8, 1, 'recvonly', ['9 G722/8000']),
	});
	talk(5, $a, $b, $c); # a G722 encoder holds its first packet back
	my @heard = talk(20, $a, $b, $c);
	sounds_like($heard[2], 20, 9, undef, "$name, before: listener");
	change_offer("$name, refused", 'refresh', $a, ft(), tt(), 2);
	is(rollback()->{'rolled-back'}, 1, "$name: rolled back");
	@heard = talk(20, $a, $b, $c);
	sounds_like($heard[0], 20, 0, $voice_b_pcmu, "$name: A");
	sounds_like($heard[1], 20, 8, $voice_a_pcma, "$name: B");
	sounds_like($heard[2], 20, 9, undef, "$name: listener");
	my @last;
	for my $voice (tone(\&ulaw, 160), "\xff" x 160) {
		$a->{payload} = $voice;
		push @last, (talk(20, $a, $b, $c))[2][-1]{payload};
	}
	isnt(unpack('H*', $last[0]), unpack('H*', $last[1]),
		"$name: the listener hears if A speaks or not");
	$sock_c->close();
}

# --- both sides ask at the same time and both are refused ---
{
	my $name = 'transcoded with glare';
	my ($a, $b) = transcoded_call($name);
	talk(10, $a, $b);
	change_offer("$name: A", 'refresh', $a, ft(), tt(), 2);
	change_offer("$name: B", 'refresh', $b, tt(), ft(), 2);
	is(rtpe_req('rollback', "$name: first", {
		'from-tag' => ft(), 'to-tag' => tt(),
	})->{'rolled-back'}, 1, "$name: the first rollback applies");
	is(rtpe_req('rollback', "$name: second", {
		'from-tag' => tt(), 'to-tag' => ft(),
	})->{'rolled-back'}, 0, "$name: nothing is left for the second");
	both_sound_right($name, $a, $b);
}

# --- a forked call: the branches are rolled back one after the other ---
{
	my $name = 'transcoded and forked';
	$audio_port += 20;
	my ($sock_a, $sock_b, $sock_c) = new_call(['198.51.100.150', $audio_port],
		['198.51.100.151', $audio_port + 2], ['198.51.100.152', $audio_port + 4]);
	my $a = phone($sock_a, 0, 160, $voice_a, 0x1111);
	my $c = phone($sock_c, 8, 160, $voice_b, 0x3333);
	my ($tag_b, $tag_c) = (tt(), new_tt());
	my %branch = ($tag_b => 'fork-b', $tag_c => 'fork-c');
	my $version = 1;
	my $offers = sub {
		my %port;
		for my $tag ($tag_b, $tag_c) {
			$port{$tag} = media_port(rtpe_req('offer', "$name: offer $branch{$tag}", {
				'from-tag' => ft(), 'via-branch' => $branch{$tag},
				($version > 1 ? ('to-tag' => $tag) : ()),
				flags => ['track-state'], %to_pcma,
				sdp => audio_sdp('198.51.100.150', $audio_port, $version, 'sendrecv', \@PCMU),
			}));
		}
		$version++;
		return \%port;
	};
	$c->{port} = $offers->()->{$tag_c};
	my %offset = ($tag_b => 2, $tag_c => 4);
	for my $tag ($tag_b, $tag_c) {
		$a->{port} = media_port(rtpe_req('answer', "$name: answer $branch{$tag}", {
			'from-tag' => ft(), 'to-tag' => $tag, 'via-branch' => $branch{$tag},
			sdp => audio_sdp($tag eq $tag_b ? '198.51.100.151' : '198.51.100.152',
				$audio_port + $offset{$tag}, 1, 'sendrecv', \@PCMA),
		}));
	}
	my @heard = talk(20, $a, $c);
	sounds_like($heard[0], 20, 0, $voice_b_pcmu, "$name, before: A");
	sounds_like($heard[1], 20, 8, $voice_a_pcma, "$name, before: C");
	$offers->();
	for my $tag ($tag_b, $tag_c) {
		is(rtpe_req('rollback', "$name: rollback $branch{$tag}", {
			'from-tag' => ft(), 'to-tag' => $tag, 'via-branch' => $branch{$tag},
		})->{'rolled-back'}, 1, "$name: $branch{$tag} rolled back");
	}
	@heard = talk(20, $a, $c);
	sounds_like($heard[0], 20, 0, $voice_b_pcmu, "$name: A");
	sounds_like($heard[1], 20, 8, $voice_a_pcma, "$name: C");
}

# --- the counts of the packets go on over a rollback ---
#
# With two clock rates a new codec handler would start its time count somewhere
# else. One minute of the call is skipped first, so that this is seen.
my $opus_silence = "\xf8\xff\xfe";
my $tone_pcmu = tone(\&ulaw, 160);
my %opus_to_pcmu = (codec => { mask => ['opus'], transcode => ['PCMU'] });
my %pcmu_to_opus = (codec => { mask => ['PCMU'], transcode => ['opus'] });
my @OPUS = ('96 opus/48000/2', '97 telephone-event/48000', '101 telephone-event/8000');
my @PCMU_EVENTS = ('0 PCMU/8000', '101 telephone-event/8000');

sub opus_call {
	my ($name, $formats_a, $formats_b, @attributes) = @_;
	my $a = phone(undef, 96, 960, $opus_silence, 0x1111);
	my $b = phone(undef, 0, 160, $tone_pcmu, 0x2222);
	@$a{qw(formats flags attributes)} = ($formats_a, \%opus_to_pcmu, \@attributes);
	@$b{qw(formats flags)} = ($formats_b, \%pcmu_to_opus);
	return agreed_call($name, $a, $b);
}

sub skip_a_minute {
	for my $phone (@_) {
		$phone->{seq} += 3000;
		$phone->{ts} += 3000 * $phone->{step};
	}
}

for my $asked_by ('A', 'B') {
	for my $change ('refresh', 'hold', 'move') {
		my $name = "Opus and PCMU, $change by $asked_by";
		my ($a, $b) = opus_call($name, \@OPUS, \@PCMU_EVENTS);
		my ($asker, $other, $asker_tag, $other_tag) = asker($asked_by, $a, $b);
		talk(20, $a, $b);
		skip_a_minute($a, $b);
		talk(5, $a, $b);
		my @before = talk(20, $a, $b);
		change_offer($name, $change, $asker, $asker_tag, $other_tag, 2);
		my @open = talk(5, $a, $b);
		rolled_back($name, $asker_tag, $other_tag);
		my @after = talk(20, $a, $b);
		sounds_like($after[0], 20, 96, undef, "$name: A");
		sounds_like($after[1], 20, 0, undef, "$name: B");
		is_deeply(jumps([@{$before[0]}, @{$open[0]}, @{$after[0]}], 960), [],
			"$name: the counts toward A go on");
		is_deeply(jumps([@{$before[1]}, @{$open[1]}, @{$after[1]}], 160), [],
			"$name: the counts toward B go on");
		sound_comes_back($name, $after[0], $a, $b);
	}
}

# Two kinds of refused offers make the counts jump. That is not caused by the
# rollback, so it is only written down; the sound has to be right.
{
	for my $srtp (0, 1) {
		my $name = 'refused offer adds PCMU, long packets' . ($srtp ? ', SDES' : '');
		my @attributes = ('ptime:20',
			$srtp ? "crypto:1 $srtp_suite inline:$sdes_key" : ());
		local $opus_to_pcmu{'transport-protocol'} = 'RTP/AVP' if $srtp;
		local $opus_to_pcmu{SDES} = ['off'] if $srtp;
		my ($a, $b) = opus_call($name, ['96 opus/48000/2'], \@PCMU, @attributes);
		$a->{sends_with} = srtp_context($sdes_key) if $srtp;
		@$b{qw(step every payload)} = (480, 3, tone(\&ulaw, 480));
		my @before = talk(60, $a, $b);
		sounds_like($before[0], 60, 96, undef, "$name, before: A");
		rtpe_req('offer', "$name: offer", {
			'from-tag' => ft(), 'to-tag' => tt(), flags => ['track-state'], %opus_to_pcmu,
			sdp => audio_sdp($a->{address}, $a->{rtp_port}, 2, 'sendrecv',
				['96 opus/48000/2', '0 PCMU/8000'], @attributes),
		});
		my @open = talk(15, $a, $b);
		is(rollback()->{'rolled-back'}, 1, "$name: rolled back");
		my @after = talk(30, $a, $b);
		sounds_like($after[0], 30, 96, undef, "$name: A");
		sounds_like($after[1], 30, 0, undef, "$name: B");
		note_jumps("$name: toward A", 960, $before[0], $open[0], $after[0]);
		note_jumps("$name: toward B", 160, $before[1], $open[1], $after[1]);
		note("$name: refused by the phone after the rollback: "
			. grep { $_->{refused} } @{$after[0]}) if $srtp;
		sound_comes_back($name, $after[0], $a, $b);
	}

	my $name = 'key-press messages at another clock rate';
	my ($a, $b) = opus_call($name, ['96 opus/48000/2', '101 telephone-event/8000'],
		\@PCMU_EVENTS);
	my @before = talk(20, $a, $b);
	change_offer($name, 'refresh', $a, ft(), tt(), 2);
	my @open = talk(5, $a, $b);
	is(rollback()->{'rolled-back'}, 1, "$name: rolled back");
	my @after = talk(20, $a, $b);
	sounds_like($after[0], 20, 96, undef, "$name: A");
	sounds_like($after[1], 20, 0, undef, "$name: B");
	note_jumps("$name: toward A", 960, $before[0], $open[0], $after[0]);
	note_jumps("$name: toward B", 160, $before[1], $open[1], $after[1]);
	sound_comes_back($name, $after[0], $a, $b);
}

# --- key presses after a rollback ---
my @key_tone = map {
	my $offset = $_ * 160;
	join('', map {
		ulaw(8000 * (sin(2 * 3.14159265 * 697 * ($offset + $_) / 8000)
			+ sin(2 * 3.14159265 * 1209 * ($offset + $_) / 8000)))
	} 0 .. 159);
} 0 .. 9;

# One phone presses the key 1, as a tone or as messages of the given type. Returns
# what the other one hears; its own type for messages is the last argument.
sub press_key {
	my ($presser, $listener, $event_type, $listens_type) = @_;
	my @heard;
	my $start;
	for my $i (0 .. 34) {
		if ($i < 5 || $i > 14) {
			speak($presser, payload => "\xff" x 160);
		}
		elsif (!defined $event_type) {
			speak($presser, payload => $key_tone[$i - 5]);
		}
		else {
			$start //= $presser->{ts} + 160;
			my $end = $i > 11;
			speak($presser, type => $event_type, ts => $start, marker => $i == 5,
				payload => pack('CCn', 1, 10 | ($end ? 0x80 : 0),
					160 * (($end ? 12 : $i) - 4)));
		}
		Time::HiRes::sleep(0.02);
		push @heard, hear($listener, 0);
	}
	push @heard, hear($listener, 0.15);
	my %heard = (tone => 0, messages => 0, ends => 0, other => 0);
	my %presses;
	for my $packet (@heard) {
		my ($event, $flags) = unpack('CC', $packet->{payload});
		if ($packet->{type} == 0) {
			$heard{tone}++ if $packet->{payload} !~ /^[\x7e\x7f\xfe\xff]*$/;
		}
		elsif (defined($listens_type) && $packet->{type} == $listens_type && $event == 1) {
			$heard{messages}++;
			$heard{ends}++ if $flags & 0x80;
			$presses{$packet->{ts}} = 1;
		}
		else {
			$heard{other}++;
		}
	}
	$heard{presses} = keys %presses;
	return \%heard;
}

for my $asked_by ('A', 'B') {
	# the messages are only on one side; rtpengine converts in both directions
	for my $messages_at ('A', 'B') {
		my $name = "key presses, messages at $messages_at, refresh by $asked_by";
		$audio_port += 20;
		my ($sock_a, $sock_b) = new_call(['198.51.100.150', $audio_port],
			['198.51.100.151', $audio_port + 2]);
		my %phone = (A => phone($sock_a, 0, 160, '', 0x1111),
			B => phone($sock_b, 0, 160, '', 0x2222));
		my %codec = (codec => $messages_at eq 'A' ? { consume => ['telephone-event'] }
			: { transcode => ['telephone-event'] });
		my $offer_sdp = sub {
			return audio_sdp('198.51.100.150', $audio_port, $_[0], 'sendrecv',
				$messages_at eq 'A' ? (\@PCMU_EVENTS, 'fmtp:101 0-15') : (\@PCMU));
		};
		my $offer = rtpe_req('offer', "$name: offer", {
			'from-tag' => ft(), flags => ['track-state'], %codec, sdp => $offer_sdp->(1),
		});
		$phone{B}{port} = media_port($offer);
		my ($type) = $offer->{sdp} =~ /^a=rtpmap:(\d+) telephone-event/m;
		my $answer_sdp = sub {
			return audio_sdp('198.51.100.151', $audio_port + 2, $_[0], 'sendrecv',
				$messages_at eq 'A' ? \@PCMU : ['0 PCMU/8000', "$type telephone-event/8000"]);
		};
		$phone{A}{port} = media_port(rtpe_req('answer', "$name: answer", {
			'from-tag' => ft(), 'to-tag' => tt(), sdp => $answer_sdp->(1),
		}));
		my ($with, $without) = $messages_at eq 'A' ? ('A', 'B') : ('B', 'A');
		$type = 101 if $messages_at eq 'A';
		my $check = sub {
			my ($when) = @_;
			my $heard = press_key($phone{$with}, $phone{$without}, $type);
			ok($heard->{tone} >= 5 && !$heard->{other}, "$name, $when: $without hears a tone")
				or diag(explain($heard));
			$heard = press_key($phone{$without}, $phone{$with}, undef, $type);
			ok($heard->{messages} >= 5 && !$heard->{other}, "$name, $when: $with gets messages")
				or diag(explain($heard));
			ok($heard->{presses} == 1 && $heard->{ends},
				"$name, $when: they are one key press with an end")
				or diag(explain($heard));
		};
		$check->('before');
		my ($asker_tag, $other_tag) = $asked_by eq 'A' ? (ft(), tt()) : (tt(), ft());
		my $reverse = $messages_at eq 'A' ? { transcode => ['telephone-event'] }
			: { consume => ['telephone-event'] };
		rtpe_req('offer', "$name: refused offer", {
			'from-tag' => $asker_tag, 'to-tag' => $other_tag, flags => ['track-state'],
			$asked_by eq 'A' ? (%codec, sdp => $offer_sdp->(2))
				: (codec => $reverse, sdp => $answer_sdp->(2)),
		});
		rolled_back($name, $asker_tag, $other_tag);
		$check->('after the rollback');
	}
}

# --- several formats are possible and one of them was chosen ---
#
# [name, formats of A, codec request, formats that B answers, format that A gets and
# sends, format that B gets and sends]
for my $chosen (
	['format chosen for A', ['0 PCMU/8000', '9 G722/8000'],
		{ mask => ['all'], accept => ['G722'], transcode => ['PCMA'] }, \@PCMA, 9, 8],
	['format chosen by B', \@PCMU, { mask => ['PCMU'], transcode => ['PCMA', 'G722'] },
		['9 G722/8000', '8 PCMA/8000'], 0, 9],
) {
	my ($name, $formats_a, $codec, $formats_b, $type_a, $type_b) = @$chosen;
	$audio_port += 20;
	my ($sock_a, $sock_b) = new_call(['198.51.100.150', $audio_port],
		['198.51.100.151', $audio_port + 2]);
	# the side without G722 speaks a tone
	my $a = phone($sock_a, $type_a, 160, $type_a ? $voice_a : $tone_pcmu, 0x1111);
	my $b = phone($sock_b, $type_b, 160, $type_b == 8 ? tone(\&alaw, 160) : $voice_b, 0x2222);
	my %request = ('from-tag' => ft(), flags => ['track-state'], codec => $codec);
	$b->{port} = media_port(rtpe_req('offer', "$name: offer", { %request,
		sdp => audio_sdp('198.51.100.150', $audio_port, 1, 'sendrecv', $formats_a),
	}));
	$a->{port} = media_port(rtpe_req('answer', "$name: answer", {
		'from-tag' => ft(), 'to-tag' => tt(),
		sdp => audio_sdp('198.51.100.151', $audio_port + 2, 1, 'sendrecv', $formats_b),
	}));
	talk(5, $a, $b); # a G722 encoder holds its first packet back
	my ($to_a, $to_b) = talk(20, $a, $b);
	sounds_like($to_a, 20, $type_a, undef, "$name, before: A");
	sounds_like($to_b, 20, $type_b, undef, "$name, before: B");
	rtpe_req('offer', "$name: refused offer", { %request, 'to-tag' => tt(),
		sdp => audio_sdp('198.51.100.150', $audio_port, 2, 'sendrecv', $formats_a),
	});
	is(rollback()->{'rolled-back'}, 1, "$name: rolled back");
	($to_a, $to_b) = talk(20, $a, $b);
	sounds_like($to_a, 20, $type_a, undef, "$name: A");
	sounds_like($to_b, 20, $type_b, undef, "$name: B");
	sound_comes_back($name, $type_a == 9 ? ($to_a, $a, $b) : ($to_b, $b, $a));
}

# --- SRTP in the form of RFC 8643 ---
#
# This form has the protocol name of plain RTP. After a rollback the media has to
# be encrypted again, not only named as before.
sub osrtp_sdp {
	my ($phone, $port, $version, $protocol, $crypto) = @_;
	return phone_sdp({ %$phone, protocol => $protocol,
		attributes => $crypto ? ["crypto:1 $srtp_suite inline:$sdes_key"] : [] },
		$port, $version, 'sendrecv');
}

# [name, side with SRTP (undef: nobody), protocol, transcoded, changes]
for my $osrtp (
	['A offers it', 'A', 'RTP/AVP', 0, ['refresh', 'A'], ['refresh', 'B'], ['move', 'A'],
		['refresh without a key', 'A']],
	['A offers it, transcoded', 'A', 'RTP/AVP', 1, ['refresh', 'A']],
	['rtpengine offers it to B', 'B', 'RTP/AVP', 0, ['refresh', 'A'], ['refresh', 'B']],
	['A offers it with feedback', 'A', 'RTP/AVPF', 0, ['refresh', 'A']],
	['only the refused offer has it', undef, 'RTP/AVP', 0, ['refresh', 'A']],
) {
	my ($case, $srtp_side, $protocol, $transcoded, @changes) = @$osrtp;
	for my $change (@changes) {
		my ($kind, $asked_by) = @$change;
		my $name = "OSRTP: $case, $kind by $asked_by";
		$audio_port += 20;
		my ($sock_a, $sock_b) = new_call(['198.51.100.150', $audio_port],
			['198.51.100.151', $audio_port + 2], ['198.51.100.150', $audio_port + 4]);
		my $type_b = $transcoded ? 8 : 0;
		my %phone = (A => phone($sock_a, 0, 160, $voice_a, 0x1111),
			B => phone($sock_b, $type_b, 160, $voice_b, 0x2222));
		@{$phone{A}}{qw(address formats)} = ('198.51.100.150', \@PCMU);
		@{$phone{B}}{qw(address formats)} = ('198.51.100.151', $transcoded ? \@PCMA : \@PCMU);
		my $secure = $srtp_side // '';
		my %to_b = (flags => ['track-state'], $transcoded ? %to_pcma : (),
			$secure eq 'B' ? (OSRTP => ['offer']) : ('transport-protocol' => 'RTP/AVP'));

		my $offer = rtpe_req('offer', "$name: offer", { 'from-tag' => ft(), %to_b,
			sdp => osrtp_sdp($phone{A}, $audio_port, 1, $protocol, $secure eq 'A') });
		my $answer = rtpe_req('answer', "$name: answer", {
			'from-tag' => ft(), 'to-tag' => tt(),
			sdp => osrtp_sdp($phone{B}, $audio_port + 2, 1, 'RTP/AVP', $secure eq 'B') });
		$phone{B}{port} = media_port($offer);
		$phone{A}{port} = media_port($answer);
		my $key;
		if ($srtp_side) {
			$key = sdes_key_of(($srtp_side eq 'A' ? $answer : $offer)->{sdp});
			ok($key, "$name: $srtp_side gets a key") or next;
			$phone{$srtp_side}{sends_with} = srtp_context($sdes_key);
			$phone{$srtp_side}{hears_with} = srtp_context($key);
		}
		my $check = sub {
			my ($when) = @_;
			secure_sound_right("$name, $when", $transcoded, @phone{'A', 'B'});
		};
		$check->('before');

		my ($asker_tag, $other_tag) = $asked_by eq 'A' ? (ft(), tt()) : (tt(), ft());
		my $crypto = $srtp_side ? $srtp_side eq $asked_by && $kind ne 'refresh without a key' : 1;
		rtpe_req('offer', "$name: refused offer", {
			'from-tag' => $asker_tag, 'to-tag' => $other_tag,
			$asked_by eq 'A' ? %to_b : (flags => ['track-state']),
			sdp => osrtp_sdp($phone{$asked_by}, $audio_port
					+ ($asked_by eq 'B' ? 2 : $kind eq 'move' ? 4 : 0), 2,
				$asked_by eq 'A' ? $protocol : 'RTP/AVP', $crypto),
		});
		talk(5, @phone{'A', 'B'}) if $kind eq 'refresh without a key';
		rolled_back($name, $asker_tag, $other_tag);
		$check->('after the rollback');

		# the next SDP toward the phone names the encryption again
		next unless $case eq 'A offers it' && $kind eq 'refresh' && $asked_by eq 'A';
		my $next = rtpe_req('offer', "$name: accepted refresh by B", {
			'from-tag' => tt(), 'to-tag' => ft(), flags => ['track-state'],
			sdp => osrtp_sdp($phone{B}, $audio_port + 2, 2, 'RTP/AVP', 0),
		});
		like($next->{sdp}, qr{^m=audio \d+ RTP/AVP }m, "$name: the next SDP keeps the form");
		is(sdes_key_of($next->{sdp}), $key, "$name: the next SDP has the agreed key");
		my $accepted = rtpe_req('answer', "$name: answer to the refresh by B", {
			'from-tag' => tt(), 'to-tag' => ft(),
			sdp => osrtp_sdp($phone{A}, $audio_port, 3, $protocol, 1),
		});
		$phone{A}{port} = media_port($next);
		$phone{B}{port} = media_port($accepted);
		$check->('after the refresh by B');
	}
}

# --- the packet counters of SDES ---
#
# The rollover count is not in the packet. An offer with a new address sets it back,
# a rollback has to bring it back. The two sides have different suites: with the same
# one rtpengine gives the key of one side to the other and decrypts nothing.
my %sdes_side = (
	A => ['AES_CM_128_HMAC_SHA1_80', $sdes_key, encode_base64('abcdefghij' x 3, '')],
	B => ['AES_CM_128_HMAC_SHA1_32', encode_base64('0987654321' x 3, ''),
		encode_base64('jihgfedcba' x 3, '')],
);

sub sdes_call {
	my ($name, $transcoded, $seq) = @_;
	my %phone = (A => phone(undef, 0, 160, $voice_a, 0x1111),
		B => phone(undef, $transcoded ? 8 : 0, 160, $voice_b, 0x2222));
	$phone{A}{formats} = \@PCMU;
	$phone{B}{formats} = $transcoded ? \@PCMA : \@PCMU;
	for my $side ('A', 'B') {
		my ($suite, $key) = @{$sdes_side{$side}};
		my $other_suite = $sdes_side{$side eq 'A' ? 'B' : 'A'}[0];
		@{$phone{$side}}{qw(protocol suite attributes seq)}
			= ('RTP/SAVP', $suite, ["crypto:1 $suite inline:$key"], $seq);
		$phone{$side}{sends_with} = srtp_context($key, $suite);
		$phone{$side}{flags} = { DTLS => 'off', SDES => ["only-$other_suite"],
			$transcoded ? $side eq 'A' ? %to_pcma : %to_pcmu : () };
	}
	return agreed_call($name, @phone{'A', 'B'});
}

# Single packets with gaps, so that the count rolls over quickly; every gap is small
# enough for the estimate of RFC 3711.
sub go_on_to {
	my ($seq, @phones) = @_;
	while ($phones[0]{seq} < $seq) {
		for my $phone (@phones) {
			my $next = $phone->{seq} + 21844;
			$phone->{seq} = ($next < $seq ? $next : $seq) - 1;
		}
		talk(1, @phones);
	}
}

# The counters themselves, before the next packet: its estimate would repair a value that
# is only near the right one. The count toward the other phone may be behind.
sub counters_right {
	my ($name, $asker, $other, $asker_tag, $other_tag) = @_;
	my $tags = rtpe_req('query', "$name: query", {})->{tags};
	for my $counter (['from the phone that asked', $asker_tag, 'ingress SSRCs', $asker],
			['toward the phone that asked', $asker_tag, 'egress SSRCs', $other],
			['from the other phone', $other_tag, 'ingress SSRCs', $other]) {
		my ($which, $tag, $list, $phone) = @$counter;
		my ($entry) = grep { $_->{SSRC} == $phone->{ssrc} } @{$tags->{$tag}{medias}[0]{$list}};
		is($entry->{'last RTP seq'}, $phone->{seq}, "$name: the count $which");
	}
}

# [name, change, new key, rollovers before the offer, packets while it is open, lower
# 16 bits of the last sequence number before it, numbers that pass while it is open]
for my $counters (
	['move, 1 rollover before', 'move', 0, 1, 5],
	['move, 2 rollovers before', 'move', 0, 2, 5],
	['move with a new key, 1 rollover before', 'move', 1, 1, 5],
	['move with a new key, 2 rollovers before', 'move', 1, 2, 5],
	['refresh with a new key, 1 rollover before', 'refresh', 1, 1, 5],
	['refresh with a new key, 2 rollovers before', 'refresh', 1, 2, 5],
	['move without packets', 'move', 0, 1, 0],
	['move with a rollover while the offer is open', 'move', 0, 1, 5, 0xfffd],
	['move, then sequence number 0', 'move', 0, 1, 5, 0xffff],
	['move, sequence number 0 after the rollback', 'move', 0, 1, 0, 0xffff],
	['refresh, 40000 numbers while the offer is open', 'refresh', 0, 1, 5, undef, 40000],
) {
	my ($case, $change, $new_key, $rollovers, $packets, $last, $further) = @$counters;
	for my $asked_by ('A', 'B') {
		my $name = "SDES counters: $case, by $asked_by";
		my ($a, $b) = sdes_call($name, 0, 65500);
		talk(10, $a, $b);
		go_on_to($rollovers * 0x10000 + 100, $a, $b);
		secure_sound_right("$name, before", 0, $a, $b);
		go_on_to($rollovers * 0x10000 + $last, $a, $b) if $last;
		my ($asker, $other, $asker_tag, $other_tag) = asker($asked_by, $a, $b);
		my $offers = $new_key ? { %$asker,
			attributes => ["crypto:1 $asker->{suite} inline:$sdes_side{$asked_by}[2]"] } : $asker;
		change_offer($name, $change, $offers, $asker_tag, $other_tag, 2);
		go_on_to($a->{seq} + $further, $a, $b) if $further;
		talk($packets, $a, $b);
		rolled_back($name, $asker_tag, $other_tag);
		counters_right($name, $asker, $other, $asker_tag, $other_tag);
		secure_sound_right("$name, after the rollback", 0, $a, $b);
	}
}

# A translated stream has its own number, which a gap does not move. So the rollover
# comes by sending on.
for my $asked_by ('A', 'B') {
	my $name = "SDES counters: transcoded, move by $asked_by";
	my ($a, $b) = sdes_call($name, 1, 65510);
	talk(40, $a, $b);
	secure_sound_right("$name, before", 1, $a, $b);
	my ($asker, $other, $asker_tag, $other_tag) = asker($asked_by, $a, $b);
	change_offer($name, 'move', $asker, $asker_tag, $other_tag, 2);
	talk(5, $a, $b);
	rolled_back($name, $asker_tag, $other_tag);
	secure_sound_right("$name, after the rollback", 1, $a, $b);
}

# The index of SRTCP is in the packet. rtpengine must never use one twice.
for my $change ('refresh', 'move') {
	my $name = "SRTCP index, $change";
	my ($a, $b) = sdes_call($name, 0, 1000);
	my ($rtcp_a, $rtcp_b) = map {
		IO::Socket::IP->new(Type => &SOCK_DGRAM, Proto => 'udp',
			LocalHost => $_->{address}, LocalPort => $_->{rtp_port} + 1) or die;
	} $a, $b;
	my $sent = 0;
	my @index;
	my $reports = sub {
		my ($count) = @_;
		for (1 .. $count) {
			my $report = pack('CCnNNNNNN', 0x80, 200, 6, $b->{ssrc}, 0, 0, $b->{ts}, $b->{seq}, 0);
			snd($rtcp_b, $b->{port} + 1, srtcp_encrypt($b->{sends_with}, $sent++, $report));
			IO::Select->new($rtcp_a)->can_read(0.3) or next;
			$rtcp_a->recv(my $received, 65535, MSG_DONTWAIT);
			push @index, srtcp_index($a->{hears_with}, $received);
		}
	};
	talk(5, $a, $b);
	$reports->(3);
	change_offer($name, $change, $b, tt(), ft(), 2);
	$reports->(3);
	rolled_back($name, tt(), ft());
	$reports->(3);
	is_deeply(\@index, [0 .. 8], "$name: it goes on by one with each report");
	$_->close() for $rtcp_a, $rtcp_b;
}

# A phone can have had two streams. The first one in the list is the one in use.
{
	my $name = 'two streams of one phone';
	my ($a, $b) = sdes_call($name, 0, 1000);
	my $streams = sub {
		my $tags = rtpe_req('query', "$name: query", {})->{tags};
		return [map { $_->{SSRC} } @{$tags->{ft()}{medias}[0]{'ingress SSRCs'}},
			@{$tags->{tt()}{medias}[0]{'egress SSRCs'}}];
	};
	talk(3, $a, $b);
	$a->{ssrc} = 0x1112;
	talk(3, $a, $b);
	is_deeply($streams->(), [(0x1112, 0x1111) x 2], "$name, before: the new one is first");
	change_offer($name, 'refresh', $a, ft(), tt(), 2);
	rolled_back($name, ft(), tt());
	is_deeply($streams->(), [(0x1112, 0x1111) x 2], "$name, after the rollback: the same order");
}

done_testing;
