package network.upn.android;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

/**
 * Review H14: with Wi-Fi and mobile data both up the tunnel must stay on the
 * best network instead of following whichever was reported last, and losing the
 * bound network must move it to the remaining candidate (or to none at all).
 */
public class UnderlyingNetworkPolicyTest {
    @Test
    public void validatedNetworkBeatsUnvalidated() {
        int cellular = UnderlyingNetworkPolicy.score(false, false, false, true);
        int wifi = UnderlyingNetworkPolicy.score(true, false, true, false);
        // Order in the tracked set does not matter: Wi-Fi is chosen either way.
        assertEquals(1, UnderlyingNetworkPolicy.bestIndex(new int[] {cellular, wifi}));
        assertEquals(0, UnderlyingNetworkPolicy.bestIndex(new int[] {wifi, cellular}));
    }

    @Test
    public void losingTheBoundNetworkMovesToTheRemainingCandidate() {
        int wifi = UnderlyingNetworkPolicy.score(true, false, true, false);
        int cellular = UnderlyingNetworkPolicy.score(true, false, false, true);
        // Both up: Wi-Fi wins, cellular is merely reported and must not steal the session.
        assertEquals(0, UnderlyingNetworkPolicy.bestIndex(new int[] {wifi, cellular}));
        // Wi-Fi lost (onLost removed it from the tracked set): cellular is next.
        assertEquals(0, UnderlyingNetworkPolicy.bestIndex(new int[] {cellular}));
        // Wi-Fi lost but still listed as unusable: cellular is still picked.
        assertEquals(1, UnderlyingNetworkPolicy.bestIndex(
                new int[] {UnderlyingNetworkPolicy.UNUSABLE, cellular}));
        // Wi-Fi lost and nothing else known: no candidate, the session is kept.
        assertEquals(-1, UnderlyingNetworkPolicy.bestIndex(new int[] {UnderlyingNetworkPolicy.UNUSABLE}));
    }

    @Test
    public void noUsableCandidateKeepsTheSession() {
        assertEquals(-1, UnderlyingNetworkPolicy.bestIndex(new int[0]));
        assertEquals(-1, UnderlyingNetworkPolicy.bestIndex(
                new int[] {UnderlyingNetworkPolicy.UNUSABLE, UnderlyingNetworkPolicy.UNUSABLE}));
        assertEquals(-1, UnderlyingNetworkPolicy.bestIndex(null));
    }

    @Test
    public void transportPreferenceAndTies() {
        int ethernet = UnderlyingNetworkPolicy.score(true, true, true, false);
        int wifi = UnderlyingNetworkPolicy.score(true, false, true, false);
        int cellular = UnderlyingNetworkPolicy.score(true, false, false, true);
        // Ethernet beats Wi-Fi, Wi-Fi beats cellular.
        assertEquals(0, UnderlyingNetworkPolicy.bestIndex(new int[] {ethernet, wifi, cellular}));
        assertEquals(0, UnderlyingNetworkPolicy.bestIndex(new int[] {wifi, cellular}));
        // A tie keeps the first candidate.
        assertEquals(0, UnderlyingNetworkPolicy.bestIndex(new int[] {wifi, wifi}));
        // Even unvalidated, Ethernet is preferred over cellular.
        int unvalidatedEthernet = UnderlyingNetworkPolicy.score(false, true, false, false);
        int unvalidatedCellular = UnderlyingNetworkPolicy.score(false, false, false, true);
        assertEquals(0, UnderlyingNetworkPolicy.bestIndex(new int[] {unvalidatedEthernet, unvalidatedCellular}));
        // Validation outranks the transport: validated cellular beats unvalidated Wi-Fi.
        int validatedCellular = UnderlyingNetworkPolicy.score(true, false, false, true);
        int unvalidatedWifi = UnderlyingNetworkPolicy.score(false, false, true, false);
        assertEquals(1, UnderlyingNetworkPolicy.bestIndex(new int[] {unvalidatedWifi, validatedCellular}));
    }
}
