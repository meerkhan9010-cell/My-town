const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_123";
const BOB_UID = "bob_456";
const CHARLIE_UID = "charlie_789";
const ADMIN_UID = "admin_001";
const ADMIN_EMAIL = "tayyabmahemood7@gmail.com";

const [emulatorHost, emulatorPortStr] = (
  process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085"
).split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

function pastDate(msOffset = 2000) {
  return new Date(Date.now() - msOffset);
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated users cannot read or write any collection", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauthDb.collection("categories").where("active", "==", true).get());
  await assertFails(unauthDb.collection("shops").where("status", "==", "APPROVED").get());
  await assertFails(unauthDb.collection("products").where("shopStatus", "==", "APPROVED").get());
  await assertFails(unauthDb.collection("orders").where("customerId", "==", ALICE_UID).get());
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).get());
  await assertFails(unauthDb.collection("settings").doc("delivery").get());
});

test("Users: owner read/write succeeds, cross-user PII read fails, self-admin escalation fails", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID, { email: "alice@example.com", email_verified: true }).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID, { email: "bob@example.com", email_verified: true }).firestore();
  const ts = pastDate(5000);

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).set({
      userId: ALICE_UID,
      name: "Alice Khan",
      phone: "03001112233",
      email: "alice@example.com",
      address: "Street 4, Model Town",
      role: "CUSTOMER",
      active: true,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Partial update switching to SHOP_OWNER succeeds
  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).update({
      role: "SHOP_OWNER",
      updatedAt: pastDate(1000),
    })
  );

  // Cannot self-promote to ADMIN
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      role: "ADMIN",
      updatedAt: pastDate(500),
    })
  );

  // Cannot write @DocumentId `id` field
  await assertFails(
    bobDb.collection("users").doc(BOB_UID).set({
      id: BOB_UID,
      userId: BOB_UID,
      name: "Bob",
      role: "CUSTOMER",
      active: true,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Cross-user PII read and unfiltered list denied
  await assertFails(bobDb.collection("users").doc(ALICE_UID).get());
  await assertFails(bobDb.collection("users").get());
});

test("Email spoofing test: unverified admin email is rejected, verified admin email succeeds", async () => {
  const spoofedAdminDb = testEnv
    .authenticatedContext("spoof_uid", { email: ADMIN_EMAIL, email_verified: false })
    .firestore();
  const realAdminDb = testEnv
    .authenticatedContext(ADMIN_UID, { email: ADMIN_EMAIL, email_verified: true })
    .firestore();
  const ts = pastDate(3000);

  const catPayload = {
    name: "Grocery Stores",
    iconKey: "grocery",
    colorHex: 0x1b8a3d,
    sortOrder: 1,
    active: true,
    createdAt: ts,
    updatedAt: ts,
  };

  await assertFails(spoofedAdminDb.collection("categories").doc("cat_grocery").set(catPayload));
  await assertSucceeds(realAdminDb.collection("categories").doc("cat_grocery").set(catPayload));
});

test("Shops: owner registers PENDING shop, non-admin cannot self-approve, query alignment enforced", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const adminDb = testEnv
    .authenticatedContext(ADMIN_UID, { email: ADMIN_EMAIL, email_verified: true })
    .firestore();
  const ts = pastDate(5000);

  // Alice cannot self-create an APPROVED shop
  await assertFails(
    aliceDb.collection("shops").doc("shop_spoof").set({
      name: "Fake Mart",
      category: "Grocery Stores",
      location: "Main Road",
      contactNumber: "03001234567",
      openingHours: "9 AM - 10 PM",
      ownerId: ALICE_UID,
      ownerName: "Alice",
      status: "APPROVED",
      featured: false,
      rating: 4.5,
      estimatedMinutes: 30,
      openNow: true,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Alice registers a PENDING shop
  await assertSucceeds(
    aliceDb.collection("shops").doc("shop_1").set({
      name: "Al-Madina Mart",
      category: "Grocery Stores",
      location: "Main Bazaar Road",
      contactNumber: "03001234567",
      openingHours: "8:00 AM - 11:00 PM",
      description: "Daily groceries",
      logoUrl: "",
      ownerId: ALICE_UID,
      ownerName: "Alice",
      status: "PENDING",
      featured: false,
      rating: 4.8,
      estimatedMinutes: 25,
      openNow: true,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Bob cannot view Alice's PENDING shop
  await assertFails(bobDb.collection("shops").doc("shop_1").get());
  // Unfiltered query fails for non-admin
  await assertFails(bobDb.collection("shops").get());

  // Alice can query her own shops
  await assertSucceeds(aliceDb.collection("shops").where("ownerId", "==", ALICE_UID).get());

  // Admin approves shop_1
  await assertSucceeds(
    adminDb.collection("shops").doc("shop_1").update({
      status: "APPROVED",
      featured: true,
      updatedAt: pastDate(1000),
    })
  );

  // Now Bob can query APPROVED shops
  await assertSucceeds(bobDb.collection("shops").where("status", "==", "APPROVED").get());
});

test("Products: owner creates & updates price/stock, cross-user modification fails", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const ts = pastDate(5000);

  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore().collection("shops").doc("shop_1").set({
      name: "Al-Madina Mart",
      category: "Grocery Stores",
      location: "Main Bazaar Road",
      contactNumber: "03001234567",
      openingHours: "8:00 AM - 11:00 PM",
      ownerId: ALICE_UID,
      ownerName: "Alice",
      status: "APPROVED",
      featured: true,
      rating: 4.8,
      estimatedMinutes: 25,
      openNow: true,
      createdAt: ts,
      updatedAt: ts,
    });
  });

  await assertSucceeds(
    aliceDb.collection("products").doc("prod_1").set({
      shopId: "shop_1",
      shopName: "Al-Madina Mart",
      ownerId: ALICE_UID,
      shopStatus: "APPROVED",
      category: "Grocery Stores",
      name: "Basmati Rice",
      description: "5 kg pack",
      price: 1650.0,
      unit: "5 kg",
      stock: 40,
      imageUrl: "",
      popular: true,
      available: true,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Alice updates price and stock
  await assertSucceeds(
    aliceDb.collection("products").doc("prod_1").update({
      price: 1700.0,
      stock: 35,
      available: true,
      updatedAt: pastDate(1000),
    })
  );

  // Bob cannot modify Alice's product
  await assertFails(
    bobDb.collection("products").doc("prod_1").update({
      price: 1.0,
      updatedAt: pastDate(500),
    })
  );

  // Bob can query approved products
  await assertSucceeds(
    bobDb.collection("products").where("shopStatus", "==", "APPROVED").get()
  );
});

test("Orders: customer creates PENDING order, shop owner advances status, terminal DELIVERED locked", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const charlieDb = testEnv.authenticatedContext(CHARLIE_UID).firestore();
  const adminDb = testEnv
    .authenticatedContext(ADMIN_UID, { email: ADMIN_EMAIL, email_verified: true })
    .firestore();
  const ts = pastDate(5000);

  await assertSucceeds(
    aliceDb.collection("orders").doc("ORD_1001").set({
      customerId: ALICE_UID,
      customerName: "Alice Khan",
      phoneNumber: "03001112233",
      deliveryAddress: "House 12, Model Town",
      items: [
        {
          productId: "prod_1",
          shopId: "shop_1",
          shopName: "Al-Madina Mart",
          productName: "Basmati Rice",
          unit: "5 kg",
          unitPrice: 1650.0,
          quantity: 1,
          imageUrl: "",
        },
      ],
      shopOwnerIds: [BOB_UID],
      subtotal: 1650.0,
      deliveryCharge: 100.0,
      totalAmount: 1750.0,
      paymentMethod: "Cash on Delivery",
      status: "PENDING",
      notes: "Ring bell",
      orderedViaWhatsApp: false,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Third party Charlie cannot read or list
  await assertFails(charlieDb.collection("orders").doc("ORD_1001").get());
  await assertFails(charlieDb.collection("orders").get());

  // Customer cannot mutate order status
  await assertFails(
    aliceDb.collection("orders").doc("ORD_1001").update({
      status: "DELIVERED",
      updatedAt: pastDate(1000),
    })
  );

  // Shop owner Bob can list his shop's orders and update status
  await assertSucceeds(
    bobDb.collection("orders").where("shopOwnerIds", "array-contains", BOB_UID).get()
  );
  await assertSucceeds(
    bobDb.collection("orders").doc("ORD_1001").update({
      status: "DELIVERED",
      updatedAt: pastDate(1000),
    })
  );

  // Terminal state lock: Bob cannot mutate once DELIVERED, Admin can
  await assertFails(
    bobDb.collection("orders").doc("ORD_1001").update({
      status: "PENDING",
      updatedAt: pastDate(500),
    })
  );
  await assertSucceeds(
    adminDb.collection("orders").doc("ORD_1001").update({
      status: "DISPATCHED",
      updatedAt: pastDate(400),
    })
  );
});

test("Settings: signed-in users can read delivery config, only Admin can modify", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const adminDb = testEnv
    .authenticatedContext(ADMIN_UID, { email: ADMIN_EMAIL, email_verified: true })
    .firestore();

  const payload = {
    baseDeliveryCharge: 120.0,
    freeDeliveryThreshold: 2500.0,
    freeDeliveryEnabled: true,
    estimatedDeliveryTime: "30 - 45 mins",
    whatsappSupportNumber: "03087877813",
    updatedAt: pastDate(1000),
  };

  await assertFails(aliceDb.collection("settings").doc("delivery").set(payload));
  await assertSucceeds(adminDb.collection("settings").doc("delivery").set(payload));
  await assertSucceeds(aliceDb.collection("settings").doc("delivery").get());
});
